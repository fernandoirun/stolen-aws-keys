**[Leer en español](runbook.es.md)**

# What to do when the alert goes off

This guide is for whoever is on call. You need AWS CloudShell, or a Linux or Mac terminal with the AWS CLI. The commands are written for Bash: on a Mac type `bash` first, and on Windows use CloudShell. You also need a role that can manage IAM, CloudTrail, EC2 and Auto Scaling. Do not work signed in as the user in the alert.

> [!NOTE]
> The commands were checked against the AWS CLI reference (version 2.44, December 2026). They have not been run against a real account.
>
> Words in CAPITALS, such as `KEY` or `REGION`, are replaced with the ones in the case. A command that changes something and prints nothing has worked.

## 1. Is it a theft?

If the alert is **The logs went quiet**, start at step 4, because there may be no case.

For any other, open the Key Watch app in Splunk, go to **Cases** and click on the line of the key. Two panels appear below it, and you will need them later. Before that, take two minutes to look at three columns of that line.

![Two cases in Splunk: the decoy, and the key of the website, which is selected. The second one has six signals, two addresses, two users and thirteen different calls.](images/cases.png)

| Look at | It may be innocent if |
|---|---|
| `from` | It is the new address of our server or our office |
| `did` | It is what that key does every day |
| `who` | Whoever looks after that program picks up the phone and says "that was me" |

If nobody answers in those two minutes, treat it as a theft. A key that was switched off by mistake is switched on again with the same command, with `Active` instead of `Inactive`.

**Go straight to step 2** if the key has created something (`did` has a call with `Create`), if it is the decoy (`what it was for` says `decoy`), or if it can manage users. Splunk does not show the last one, so if you do not know, act as if it can.

Only the person who looks after the service can ask you to wait, and only if switching the key off would stop the business. Agree if the key can do little and it is none of those three cases.

## 2. Switch it off, and everything that came out of it

Run `aws sts get-caller-identity` and check that you are not signed in as the user in the alert. Then save a copy of the users, the roles and their permissions. If `last seen` in the case is less than half an hour ago, the thief may still be working: switch everything off first, and make this copy at the end of this step.

```bash
CASE="case-$(date -u +%Y%m%dT%H%MZ)"; mkdir "$CASE"
aws iam get-account-authorization-details > "$CASE/before.json"
```

The panel **What to switch off** gives the commands. Each line has one, and together they cover every key, password, session and role that came out of the key in the last 90 days, so some of them may be ours. Compare the column `since` with the `started` of the case. The stolen key has no date there, and its command is always run. If `since` is earlier than `started`, the line is probably ours: ask whoever looks after it before you run the command. The exception is a line with several sessions in the column `what`. Its date is the one of the oldest, and a newer one may be the thief's, so run that command without waiting.

![The panel What to switch off, with four lines: the stolen key, the session asked for with it, the key of support-aws, and its password together with a console session. Each line has its command.](images/what-to-switch-off.png)

Take a screenshot of the panel. You will compare it later.

Run first the commands that end in `Inactive`. **Only then** write this file, because it cancels the sessions asked for before the moment you write it:

```bash
cat > revoke-before-now.json <<EOF
{"Version": "2012-10-17", "Statement": [{"Effect": "Deny", "Action": "*", "Resource": "*",
  "Condition": {"DateLessThan": {"aws:TokenIssueTime": "$(date -u +%Y-%m-%dT%H:%M:%SZ)"}}}]}
EOF
```

Now run the others, in order. There are several because each thing is stopped in a different way:

| What the thief has | What stops it |
|---|---|
| The stolen key | Making it inactive. **It does not stop the sessions already asked for with it**, which can last 36 hours |
| A session of the same user | A rule on the user that refuses every session asked for before the time written in the file |
| A session of a role | The same rule on the role. It also throws out everybody else who was using it, so tell them. If it is your own role, sign in again |
| A user it made, or one of ours whose password it changed | Making the key it made inactive and denying the user everything. If the user is ours, its program stops too |
| A role it made | Denying the role everything |
| A role of ours that it opened to people outside | Putting back who could use it, writing `revoke-before-now.json` again, and only then the rule for the sessions |

- **Who could use a role of ours before** is in Terraform, or in Splunk with a time range that goes back far enough: `index=aws eventName IN (CreateRole, UpdateAssumeRolePolicy) requestParameters.roleName=NAME`. Take the last one before the theft and save only its `assumeRolePolicyDocument` or its `policyDocument` as `who-could-use-it-before.json`, which is the file the command asks for. Do not take it from `before.json`, because that copy was made after the change. AWS calls this the trust policy, and each role has its own. If there are two roles, save `who-could-use-it-before.json` again with the policy of the second one before you run its command.
- **The root user** accepts no rules. Sign in as root, make the key inactive there and go on with the other commands.
- **`NoSuchEntity`** means that something in the command does not exist, and the message says what. A user may have another name now: `aws iam get-access-key-last-used --access-key-id KEY` says which one, and every command with the old name has to be repeated. If it is a key or a role, somebody has already deleted it: write it down and go on.
- **`LimitExceeded`** means that there is no room for another rule. This denies everything and needs no room: `aws iam put-user-permissions-boundary --user-name NAME --permissions-boundary arn:aws:iam::aws:policy/AWSDenyAll`. For a role it is `put-role-permissions-boundary` with `--role-name NAME`.
- **A role with a whole ARN for a name** is in another account, and nothing here can stop it. A role that starts with `AWSReservedSSO_` is switched off in IAM Identity Center.

Do not delete anything yet. A deleted key cannot come back, and its history goes with it.

## 3. Has it stopped?

If the `signals` of the case have `the logs were touched`, do step 4 first. Until the logs are back, Splunk cannot tell you whether it has stopped.

AWS takes a while to apply a change everywhere. One engineer measured almost eleven minutes in the slowest services, so at first it is normal to see **it is not over yet**.

When half an hour has passed, write `revoke-before-now.json` again and repeat the commands that start with `aws iam put-user-policy`: a session asked for in those minutes is newer than the first rule. Write down the time in the time zone of `last seen`.

Wait another fifteen minutes, because CloudTrail is slow to tell what happens. Then reload the page and click on the line again, because the panels do not refresh by themselves:

1. Compare **What to switch off** with your screenshot. If there is a new command, or a new key in `what`, write `revoke-before-now.json` again and run that command.
2. Go to the last page of **Everything it did**, where the newest lines are. If one says `it worked` and is later than the time you wrote down, something is still open: see which key it was and go back to step 2. `sts:GetCallerIdentity` does not count, because AWS always answers it.

## 4. Are any logs missing?

Run the first command alone. Its table has the `TRAIL_ARN` and the `HOME_REGION` that the others need.

```bash
aws cloudtrail describe-trails --query 'trailList[].[Name,HomeRegion,IsMultiRegionTrail,S3BucketName,TrailARN]' --output table
aws cloudtrail get-trail-status --name TRAIL_ARN --region HOME_REGION
aws cloudtrail get-event-selectors --trail-name TRAIL_ARN --region HOME_REGION
```

If the second one says that `IsLogging` is `false`, start it again:

```bash
aws cloudtrail start-logging --name TRAIL_ARN --region HOME_REGION
```

The trail is what sends the logs to Splunk. It can be running and recording less than before: `get-event-selectors` normally says `All` in `ReadWriteType` and `true` in `IncludeManagementEvents`. It can also be sending everything to another bucket, and the table shows that. To see what was changed, search Splunk for `index=aws eventName IN (UpdateTrail, PutEventSelectors)`.

If our trail is not in the table, run the first command again with `--region` and the region we normally use, because a trail for a single region only shows there. If it is still missing, it was deleted: create it again in the CloudTrail console with the same bucket, and check that it is running. If the alert names `guardduty`, check in its console that it is on and has no new filters or trusted lists.

What Splunk missed is still in AWS for 90 days, in each region (users and keys, in `us-east-1`):

```bash
aws cloudtrail lookup-events --region REGION --lookup-attributes AttributeKey=AccessKeyId,AttributeValue=KEY
```

This command finds one key at a time, so repeat it with each key in the case. A key made while the logs were missing is not in the case, but the call that made it is in what the command returns. Look for `CreateAccessKey`, `AssumeRole`, `GetSessionToken` and `GetFederationToken`, and read the new key in `responseElements`. Then repeat the command with the new key, and switch it off as in step 2.

If there is no case, find out who touched the logs. Run the same command with `AttributeKey=EventName,AttributeValue=StopLogging`, and then with `DeleteTrail`, `UpdateTrail` and `PutEventSelectors`. The key that did it is your `KEY`: go to step 2. If nobody touched them and the trail is running, look at `LatestDeliveryTime` in what `get-trail-status` returned. If it is recent, the logs are reaching the bucket and the connection with Splunk has failed. If it is old, the account may just have been quiet.

## 5. What did it leave behind?

The panel **Everything it did** has the list. Before touching each thing, ask whoever looks after it: a program of ours may have done it with the same key.

- **Users, roles and keys** were already stopped in step 2. The ones the thief made are deleted when the case is closed. A user made without a key or a password does not appear in **What to switch off**: look for `iam:CreateUser` in **Everything it did**.
- **What was ours before the thief touched it** may be missing there too: an old key switched on again (`iam:UpdateAccessKey`), or a role or a password that one of our programs had made (`iam:UpdateAssumeRolePolicy`, `iam:UpdateLoginProfile`). Look for those three calls, and stop what they changed as in step 2.
- **Permissions given to users, groups or roles of ours**, and new identity providers: look for `Attach`, `Detach`, `Put`, `Delete`, `AddUserToGroup`, `Provider`, `TrustAnchor` and `DeactivateMFADevice` in the column `call`, and undo in the IAM console what nobody recognises.
- **A policy with a new version**: `aws iam list-policy-versions --policy-arn ARN` shows them with their dates. Go back to the old one with `aws iam set-default-policy-version --policy-arn ARN --version-id vN`.
- **EC2 instances**, in every region and not only in ours:

```bash
for r in $(aws ec2 describe-regions --query 'Regions[].RegionName' --output text); do
  aws ec2 describe-instances --region "$r" --output text \
    --query "Reservations[].Instances[].['$r',InstanceId,InstanceType,State.Name,LaunchTime,Tags[?Key=='aws:autoscaling:groupName']|[0].Value]"
done
```

The thief's instances are the ones that match an `ec2:RunInstances` that says `it worked` in **Everything it did**, by region, type and time. The command above gives the time in UTC, and the panel gives it in the time zone of `last seen`. If you are not sure about one, ask before stopping it.

If the last column has a name and not `None`, an Auto Scaling group made that instance, and there is no `RunInstances` for it. Look for `autoscaling:CreateAutoScalingGroup` or `autoscaling:UpdateAutoScalingGroup` in the same region, a little earlier. Freeze the group first, or it will delete the ones you stop and start new ones. Do not delete the group, because its instances go with it.

```bash
aws autoscaling suspend-processes --auto-scaling-group-name NAME --region REGION
```

Then stop the instances:

```bash
aws ec2 stop-instances --instance-ids ID --region REGION
```

Stop them and do not terminate them, because the disk is evidence.

## 6. Ask for help

- **AWS**: open a case from the affected account, in the support console. Say it is an urgent security incident. It can be done with any support plan, and it is also where unexpected charges are discussed. Never paste the secret part of the key.
- **Whoever decides about personal data**, if the key could read any. In Europe the company has 72 hours to tell the authority from the moment it knows.

## 7. Before closing the case

- [ ] We know how the key got out, and that place is fixed.
- [ ] The program works again, with a role if it runs in AWS or in GitHub Actions, so that there is no key to steal.
- [ ] Every password the key could read has been changed.
- [ ] What the thief created has been deleted. The rule on the sessions stays at least 36 hours.
- [ ] If the thief set a password on a user of ours, it has been changed again.
- [ ] After that, `AWSDenyAll` and the quarantine policy, if AWS put one, have been taken off the users and roles that are ours.
- [ ] The passwords and roles of ours that the thief changed have been taken off the list in Splunk. If they stay there, what they do counts as the thief's for 90 days. A Splunk administrator runs this in the **Search** page of Key Watch: `| inputlookup key_family | search NOT born IN ("password of NAME", "role NAME") | outputlookup override_if_empty=false key_family`
- [ ] The key register (`key_register.csv`) is up to date.
- [ ] We wrote down when it started, when we knew, when we switched it off and when it was over.

## Where this comes from

AWS's own [playbook for stolen credentials](https://github.com/aws-samples/aws-incident-response-playbooks/blob/master/playbooks/IRP-CredCompromise.md), its guide to [cancelling role sessions](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_use_revoke-sessions.html) and its article on [recovering from an exposed key](https://repost.aws/articles/ARTdf-AQfbTy--wzQmf2JOOg/managing-exposed-aws-access-keys-part-3-recovery-responding-to-an-exposed-aws-access-key). The eleven minutes are from [410 tests by one engineer](https://hackernoon.com/i-revoked-aws-credentials-410-times-heres-what-i-found), who tried deleting the key and several kinds of rule. Rules like the ones used here took about as long as deleting it.
