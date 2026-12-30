**[Leer en español](runbook.es.md)**

# What to do when the alert goes off

You need AWS CloudShell, or Bash with the AWS CLI on Linux or Mac, and a role that can manage IAM, CloudTrail, EC2 and Auto Scaling. Never work as the user in the alert.

Replace the words in CAPITALS with the ones in the case. A command that changes something and prints nothing has worked. I've checked them against the AWS CLI reference (2.44, December 2026), never in a real account.

## 1. Is it a theft?

If the alert is **The logs went quiet**, go to step 4.

If not, open Key Watch in Splunk, go to **Cases** and click on the key. Give these columns two minutes at most.

![Cases in Splunk, with the decoy on the first line and the key of the website selected on the second.](images/cases.png)

| Column | It may be innocent if |
|---|---|
| `from` | It's a new address of our server or office |
| `did` | It's what that key does every day |
| `who` | You call whoever looks after that program and it was them |

If nobody answers, it's a theft. A key switched off by mistake comes back with the same command and `Active`.

**Go straight to step 2** if:

- `did` has a call with `Create`.
- `what it was for` says `decoy`.
- The key can manage users, or you don't know (Splunk doesn't show it).

Otherwise, whoever looks after the service can ask you to wait, if switching it off stops the business and the key can do little.

## 2. Switch off the key and everything that came out of it

Run `aws sts get-caller-identity` and check that you aren't the user in the alert.

Save a copy of the users, roles and permissions. If `last seen` is less than half an hour ago, leave this for the end of the step.

```bash
CASE="case-$(date -u +%Y%m%dT%H%MZ)"; mkdir "$CASE"
aws iam get-account-authorization-details > "$CASE/before.json"
```

**What to switch off** has one command per line. Take a screenshot for step 3.

![The panel What to switch off with four lines, each one with its command.](images/what-to-switch-off.png)

Some may be ours. Look at `since`:

- Earlier than the `started` of the case: ask whoever looks after it before you run the command.
- Empty: it's the stolen key. Always run it.
- With several sessions in `what`: the date is only the oldest one's. Run it without asking.

First run the commands that end in `Inactive`. **Only then** write this file, which cancels the sessions asked for until that moment:

```bash
cat > revoke-before-now.json <<EOF
{"Version": "2012-10-17", "Statement": [{"Effect": "Deny", "Action": "*", "Resource": "*",
  "Condition": {"DateLessThan": {"aws:TokenIssueTime": "$(date -u +%Y-%m-%dT%H:%M:%SZ)"}}}]}
EOF
```

Now run the others, in order:

- **Making a key inactive doesn't stop its sessions**, which can last 36 hours. The commands with that file do.
- On a role, they throw out everybody who is using it. Tell them. If it's your own role, sign in again.
- Denying everything to a user of ours also stops its program.
- For a role of ours opened to people outside, put back who could use it, write `revoke-before-now.json` again, and only then run the command for its sessions.

If a command gives trouble:

- **Who could use a role of ours** (its trust policy) is in Terraform, or in Splunk with old enough dates: `index=aws eventName IN (CreateRole, UpdateAssumeRolePolicy) requestParameters.roleName=NAME`. Take the last one before the theft and save only its `assumeRolePolicyDocument` or `policyDocument` as `who-could-use-it-before.json`. Don't use `before.json`, it's from after the change. With two roles, save the policy of the second one in that file before you run its command.
- **The root user**: sign in as root, make the key inactive there and go on.
- **`NoSuchEntity`**: the message says what doesn't exist. A user may have a new name. `aws iam get-access-key-last-used --access-key-id KEY` gives it. Repeat with the new name every command that had the old one. A key or a role is already deleted: write it down and go on.
- **`LimitExceeded`**: no room for another rule. Deny everything with `aws iam put-user-permissions-boundary --user-name NAME --permissions-boundary arn:aws:iam::aws:policy/AWSDenyAll`. For a role, `put-role-permissions-boundary` with `--role-name NAME`.
- **A role with a whole ARN for a name** is in another account and can't be stopped from here. `AWSReservedSSO_` roles are switched off in IAM Identity Center.

Don't delete anything yet. A deleted key can't be recovered, and its history is lost.

## 3. Has it stopped?

If `signals` has `the logs were touched`, do step 4 first.

1. Wait half an hour. A change can take [almost eleven minutes](https://hackernoon.com/i-revoked-aws-credentials-410-times-heres-what-i-found) to reach all of AWS, and at first **it is not over yet** is normal.
2. Write `revoke-before-now.json` again and repeat the commands that start with `aws iam put-user-policy`, because there may be newer sessions. Write down the time, in the time zone of `last seen`.
3. Wait another fifteen minutes for CloudTrail. Reload the page and click on the line again.
4. Compare **What to switch off** with your screenshot. For a new command, or a new key in `what`, write `revoke-before-now.json` again and run that command.
5. Go to the last page of **Everything it did**. If a line says `it worked` after the time you wrote down, see which key it was and go back to step 2. `sts:GetCallerIdentity` doesn't count.

## 4. Are any logs missing?

Run the first command alone. Its table has the `TRAIL_ARN` and `HOME_REGION` for the others.

```bash
aws cloudtrail describe-trails --query 'trailList[].[Name,HomeRegion,IsMultiRegionTrail,S3BucketName,TrailARN]' --output table
aws cloudtrail get-trail-status --name TRAIL_ARN --region HOME_REGION
aws cloudtrail get-event-selectors --trail-name TRAIL_ARN --region HOME_REGION
```

If `IsLogging` is `false`, start it again:

```bash
aws cloudtrail start-logging --name TRAIL_ARN --region HOME_REGION
```

- `get-event-selectors` should say `All` in `ReadWriteType` and `true` in `IncludeManagementEvents`, and the bucket in the table should be ours. To see what was changed, search Splunk for `index=aws eventName IN (UpdateTrail, PutEventSelectors)`.
- If our trail isn't in the table, run the first command again with `--region` and our usual region. If it's still missing, create it again in the CloudTrail console with the same bucket and check that it's running.
- If the alert names `guardduty`, check in its console that it's on, without new filters or trusted lists.

What Splunk missed stays in AWS for 90 days, in each region (users and keys, in `us-east-1`):

```bash
aws cloudtrail lookup-events --region REGION --lookup-attributes AttributeKey=AccessKeyId,AttributeValue=KEY
```

Repeat it with each key in the case. If you find `CreateAccessKey`, `AssumeRole`, `GetSessionToken` or `GetFederationToken`, the new key is in `responseElements`. Repeat the command with it and switch it off as in step 2.

**If there is no case**, run the same command with `AttributeKey=EventName,AttributeValue=StopLogging`, and then with `DeleteTrail`, `UpdateTrail` and `PutEventSelectors`. The key that did it is your `KEY`: go to step 2.

If nobody touched them and the trail is running, look at `LatestDeliveryTime` in `get-trail-status`. If it's recent, the connection with Splunk has failed. If it's old, maybe the account was just quiet.

## 5. What did it leave behind?

Look in **Everything it did**. Ask before you touch anything, it may be a program of ours with the same key.

- **Users, roles and keys it made** were stopped in step 2. A user without a key or a password doesn't appear in **What to switch off**: look for `iam:CreateUser`.
- **Things of ours that it changed** may be missing there too. Look for `iam:UpdateAccessKey`, `iam:UpdateAssumeRolePolicy` and `iam:UpdateLoginProfile`, and stop what they changed as in step 2.
- **Permissions and identity providers**: look for `Attach`, `Detach`, `Put`, `Delete`, `AddUserToGroup`, `Provider`, `TrustAnchor` and `DeactivateMFADevice` in `call`. Undo in the IAM console what nobody recognises.
- **A policy with a new version**: `aws iam list-policy-versions --policy-arn ARN` shows the dates. Go back with `aws iam set-default-policy-version --policy-arn ARN --version-id vN`.
- **EC2 instances**, in every region:

```bash
for r in $(aws ec2 describe-regions --query 'Regions[].RegionName' --output text); do
  aws ec2 describe-instances --region "$r" --output text \
    --query "Reservations[].Instances[].['$r',InstanceId,InstanceType,State.Name,LaunchTime,Tags[?Key=='aws:autoscaling:groupName']|[0].Value]"
done
```

The thief's instances match an `ec2:RunInstances` that says `it worked`, by region, type and time (UTC here, the time zone of `last seen` in the panel). If in doubt, ask before stopping one.

If the last column isn't `None`, an Auto Scaling group made the instance. Look for `autoscaling:CreateAutoScalingGroup` or `autoscaling:UpdateAutoScalingGroup` in that region, a little earlier. Freeze the group first, or it will delete the instances you stop and start others. Don't delete the group, its instances go with it.

```bash
aws autoscaling suspend-processes --auto-scaling-group-name NAME --region REGION
```

Then stop them. Don't terminate them, the disk is evidence.

```bash
aws ec2 stop-instances --instance-ids ID --region REGION
```

## 6. Ask for help

- **AWS**: open a case in the support console, from the affected account. Any support plan will do. Say it's an urgent security incident. Unexpected charges go there too. Never paste the secret part of the key.
- **Whoever decides about personal data**, if the key could read any. In Europe you have 72 hours to tell the authority once you know.

## 7. Before closing the case

- [ ] We know how the key got out, and that place is fixed.
- [ ] The program works again, with a role instead of a key if it runs in AWS or in GitHub Actions.
- [ ] Every password the key could read is changed.
- [ ] What the thief created is deleted. The rule on the sessions stays 36 hours at least.
- [ ] If the thief set a password on a user of ours, it's changed again.
- [ ] After that, `AWSDenyAll` and AWS's quarantine policy are off our users and roles.
- [ ] The passwords and roles of ours that the thief changed are off the list in Splunk, or they count as the thief's for 90 days. A Splunk administrator runs this in **Search**, in Key Watch: `| inputlookup key_family | search NOT born IN ("password of NAME", "role NAME") | outputlookup override_if_empty=false key_family`
- [ ] The key register (`key_register.csv`) is up to date.
- [ ] The times are written down: when it started, when we knew, when we switched it off and when it ended.

AWS documents: [stolen credentials](https://github.com/aws-samples/aws-incident-response-playbooks/blob/master/playbooks/IRP-CredCompromise.md), [role sessions](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_use_revoke-sessions.html) and [exposed keys](https://repost.aws/articles/ARTdf-AQfbTy--wzQmf2JOOg/managing-exposed-aws-access-keys-part-3-recovery-responding-to-an-exposed-aws-access-key).
