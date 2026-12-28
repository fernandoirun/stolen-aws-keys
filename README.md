**[Leer en español](README.es.md)**

# stolen-aws-keys

[![ci](https://github.com/fernandoirun/stolen-aws-keys/actions/workflows/ci.yml/badge.svg)](https://github.com/fernandoirun/stolen-aws-keys/actions/workflows/ci.yml)

An access key is the password a program uses to get into Amazon Web Services (AWS). Whoever steals one can use it to make more keys, and those keep working after the stolen one is switched off. This is an app for Splunk Enterprise that notices the theft, **follows the keys and sessions that came out of the first one**, and gives the commands to switch them off.

> [!IMPORTANT]
> The company in the example, Lumen Electrical, and its keys are invented. The app runs in a real Splunk on every change, but it has never watched a real AWS account. [Further down](#what-is-checked) you can see how it is tested.

<picture>
  <source media="(min-width: 601px) and (prefers-color-scheme: dark)" srcset="docs/images/family-en-dark.png">
  <source media="(max-width: 600px) and (prefers-color-scheme: dark)" srcset="docs/images/family-en-dark-mobile.png">
  <source media="(max-width: 600px)" srcset="docs/images/family-en-light-mobile.png">
  <img src="docs/images/family-en-light.png" alt="The thief finds the photo key inside a Docker image. The key makes a session that lasts 36 hours and a new administrator called support-aws. That user has a key, used for servers in Sydney and an AI model, and a password, used to sign in and try to stop the logs. Everything ends up in one case, and a report says what to switch off.">
</picture>

[One theft](#one-theft-minute-by-minute) · [Four decisions](#four-decisions-and-why) · [The searches](#what-it-looks-for) · [What is checked](#what-is-checked) · [Use it](#use-it) · [Limits](#what-it-does-not-see)

## One theft, minute by minute

The website of Lumen Electrical has a key to save its customers' photos. Nobody limited it to the photos, so it can also create users. Somebody leaves it inside a Docker image and publishes the image.

| Minute | What happens |
|---|---|
| 0 | A program that hunts for keys tries it (`GetCallerIdentity`). It works |
| 1 | It asks how much email it could send, who the users are and which file stores there are (`GetSendQuota`, `ListUsers`, `ListBuckets`) |
| 5 | It asks for **a session that lasts 36 hours** (`GetFederationToken`), in case the key is switched off |
| 6 | It creates a user called `support-aws`, makes it an administrator and gives it a key and a password |
| 12 | It signs in to the console with that password. Two minutes later it tries to stop the logs (`StopLogging`), but a rule of the organisation does not let it |
| 19 | It tries to start large servers in Sydney and São Paulo (`RunInstances`) |
| 22 | It uses an AI model that the company pays for (`Converse`) |
| 29 | Whoever is on call switches off the stolen key, and nothing else |
| 38 | **The session and the new user are still working** |

The steps come from published reports of real thefts, like [this one by Datadog](https://securitylabs.datadoghq.com/articles/tales-from-the-cloud-trenches-the-attacker-doth-persist-too-much/), for the session, the new user and the console, and [this one by Sysdig](https://www.sysdig.com/blog/ai-assisted-cloud-intrusion-achieves-admin-access-in-8-minutes), for the large servers and the AI models. The order and the minutes are mine.

The first alert should come about ten minutes after the thief first uses the key, because CloudTrail, the AWS log, takes about five and the searches run every five. I worked that out from the schedules and have not measured it in a real account.

The last line of the table is the reason for this project. For this case, the report **What to switch off** gives four commands. The first and the third switch off the two keys. The second cuts the sessions asked for with the stolen key. The fourth denies the new user everything, also when it signs in with the password.

```text
aws iam update-access-key --user-name web-photos --access-key-id AKIAWEBPHOTOSEXAMPLE --status Inactive
aws iam put-user-policy --user-name web-photos --policy-name RevokeOldSessions --policy-document file://revoke-before-now.json
aws iam update-access-key --user-name support-aws --access-key-id AKIATHIEFMADEEXAMPLE --status Inactive
aws iam attach-user-policy --user-name support-aws --policy-arn arn:aws:iam::aws:policy/AWSDenyAll
```

[The guide for whoever is on call](docs/runbook.md) says in which order to run them and how to write the file that the second one needs. I checked the commands against the AWS CLI reference, but I have not run them in a real account.

This is the start of the case in Splunk. The calls marked in yellow come from an address that is not written down for that key. The first two are the website doing its work.

![A table in Splunk with every call, in order. The first two come from the web server. From the third on, the address is 192.0.2.66, in yellow: it asks who it is, lists users, asks for a session, creates support-aws, makes it an administrator and gives it a key and a password. The last ones are made by support-aws, and the last of all, StopLogging, says AccessDenied.](docs/images/everything-it-did.png)

## Four decisions, and why

<picture>
  <source media="(min-width: 601px) and (prefers-color-scheme: dark)" srcset="docs/images/flow-en-dark.png">
  <source media="(max-width: 600px) and (prefers-color-scheme: dark)" srcset="docs/images/flow-en-dark-mobile.png">
  <source media="(max-width: 600px)" srcset="docs/images/flow-en-light-mobile.png">
  <img src="docs/images/flow-en-light.png" alt="CloudTrail says what is done in AWS and with which key. The company writes in the key register what each key is for. Seven searches read what CloudTrail records, one of them next to the register, and each leaves a line with a weight. Another search keeps the family: which key or session came out of which. One case per theft goes off when the weights add up to two, and whoever is on call decides and switches off.">
</picture>

### 1. Every key has its job written down

A small company has few keys, and somebody knows what each one is for. That is written in a file:

```csv
access_key_id,iam_user,job,services,fixed_place
AKIAWEBPHOTOSEXAMPLE,web-photos,The website saves customers' photos,s3,yes
AKIASPAREKEYSEXAMPLE,old-invoices,decoy,,no
```

The key for the photos is meant to be used from the web server and only for files. If somebody uses it from another address, the alert goes off the first time. If it asks AWS for something else, that is a weaker sign, and it takes another one for the alert to go off. There is no need to spend weeks learning what is normal.

The second key is a decoy: no program uses it, so anybody who does has been looking where they should not.

The file has to be kept up to date. With hundreds of keys I would not do it this way.

[`app/lookups/key_register.csv`](app/lookups/key_register.csv)

### 2. One case for each theft

The theft above sets off five of the seven searches. If each one sent its own message, whoever is on call would have to work out that they are all about the same thing.

So the searches send no messages. Each one leaves a line in an index, with a weight of 1 or 2. The alert goes off when the lines of one theft add up to two: a strong sign is enough, and a weak one needs another of a different kind. It goes off again if something of a new kind happens, and every four hours while the theft goes on.

[`alerts/one-case-per-theft`](alerts/one-case-per-theft)

### 3. The case belongs to the first key

When a key creates another one, CloudTrail writes down both. A search keeps a list of which key or session came from which, and the alert follows that list back to the stolen key. That is why what `support-aws` does in Sydney appears in the case of the photo key.

In 2018 Splunk staged a theft in an invented company, for a competition, and later published the logs. In them the leaked key made 9 calls and the session it asked for made 637. An alert that only watched the key would have seen 9 of those 646 calls.

[`family`](family)

### 4. It looks at when the event arrived

CloudTrail takes about five minutes to deliver an event, and sometimes a good deal more. A search that asks for "what happened in the last ten minutes" misses the late ones. These ask for what **reached Splunk** in the last ten ("looking around", in the last hour), even if it happened up to a week before.

[`app/default/macros.conf`](app/default/macros.conf)

## What it looks for

| Search | What it notices |
|---|---|
| [Outside its job](signals/outside-its-job) | A key used from another place or for something else, the decoy, or a key nobody wrote down |
| [Found by others](signals/found-by-others) | AWS has found the key in public, or GitHub has found it in a repository and checked whether it works |
| [Looking around](signals/looking-around) | Many different questions in an hour, or many different refusals |
| [A new way in](signals/new-way-in) | Somebody who is not on the list of administrators makes a user, a key, a password or a role, changes the permissions of one, or asks for a session with `GetSessionToken` or `GetFederationToken` |
| [The logs were touched](signals/logs-off) | CloudTrail or GuardDuty stopped, deleted or changed |
| [Something we never use](signals/never-used-here) | A change in a service or a region where the company has nothing |
| [It is not over yet](signals/not-over-yet) | Something that came out of the key is still working after the key was switched off |

These weigh 2: the decoy, a key used from the wrong place, a key found by others, the logs touched, and a key of the root user that is not in the register. "It is not over yet" weighs 2 if the other signs about that key in the last 30 days add up to two, and 1 if not, because an ordinary key change also leaves sessions open. The rest weigh 1.

The folder of each search says when it can be wrong and its techniques in MITRE ATT&CK, and has the cases it is tested with. Apart from these, [another alert](alerts/logs-went-quiet) goes off when the newest event is more than an hour old, because then the searches cannot see anything either.

## What is checked

The tests run on every change, on a clean machine. They use Splunk Enterprise 10.4.6, except the one in the last row, which does not need it. The 2018 theft is a download of 335 MB, so that one only runs when a change reaches `main`, and once a month:

| What it says here | How it is checked |
|---|---|
| Each search notices what it should and nothing else | [161 invented cases](tests/test_searches.py), thefts and ordinary days |
| The tests are worth something | [169 mistakes made on purpose](tests/spoil.py), one at a time: a missing name in a list, a limit that is too high. Some test has to notice each one |
| It works from beginning to end | [Two thefts at once](tests/test_theft.py), the one above and somebody trying the decoy, in the middle of an ordinary day. Splunk's scheduler runs the app as it is installed. The alerts have to leave Splunk, one case for each theft, without repeating themselves or mentioning anybody else |
| It can deal with logs I did not write | Four of the seven searches go through [18,298 events](tests/outside.json) that Splunk publishes from its own test accounts, without knowing anything about those accounts |
| It finds a theft that somebody else staged | [Boss of the SOC v3](tests/test_bots.py), the competition of 2018. Six of the seven searches go through it, all but "something we never use". One case comes out, about the leaked key |
| The invented events look like real ones | [Compared field by field](tests/test_shapes.py) with real logs published by Splunk and Datadog. What those logs do not have is [on a list](tests/shapes.json). The names of the calls are checked against the ones AWS publishes |

The invented events only cover the cases I thought of. Before running the 2018 logs I had to add one line to the key register, for the key that Splunk itself uses to read the account. Without it there is a second case, a false one.

In Splunk's other logs, "looking around" picked out two security scanners, which is right, and also an administrator who was building a lab with Terraform. "A new way in" picked out everybody who made keys there, because nobody had told it who the administrators were. Each of those signs weighs 1, but a real company would have to fill in its lists and adjust the limits. I do not know how often it would be wrong there.

## Use it

You need Splunk Enterprise with CloudTrail already coming in, for example with the Splunk Add-on for AWS. Unless somebody has changed it, Splunk only reads the fields in the first 5,000 characters of each event and says nothing about the rest. Raise that limit first: [this is the one the tests use](tests/lab/default/limits.conf).

1. Change the first three settings in [`macros.conf`](app/default/macros.conf): where CloudTrail is, who administers users (whoever is on call included) and how long a silence can last. An administrator who works with a long-lived key is only recognised from the places written in `key_places.csv`.
2. Fill in three files in [`app/lookups`](app/lookups): `key_register.csv` (your keys), `key_places.csv` (where they are used from) and `what_we_use.csv` (the services you use, and in which region). Before a key starts using a new service, write it in the first file and in the third. If not, the alert will go off when that key changes something there.
3. Create the `key_watch` index, install the `app` folder as `key_watch` and choose where its two alerts go: **One case per theft** and **The logs went quiet**. Until you do, they only appear in Splunk's own list of triggered alerts. If you install the app again later, keep the `lookups/key_family.csv` that is on the server, because it remembers which key came from which.

To see it work without AWS you need Docker on Linux with an Intel or AMD processor, Python 3.11 or newer, and pipx. I have only tried it on Ubuntu. **`start.sh` accepts Splunk's licence and its [General Terms](https://www.splunk.com/en_us/legal/splunk-general-terms.html) in your name**, so read them first:

```bash
git clone https://github.com/fernandoirun/stolen-aws-keys
cd stolen-aws-keys
export SPLUNK_PASSWORD='one-you-make-up'
./tests/start.sh
pipx run --spec pytest pytest tests/test_theft.py
```

It takes about twenty minutes. Then the case is at `http://localhost:8000`, in the Key Watch app, with the user `admin`.

## What it does not see

- **What happens to each file.** CloudTrail does not record who reads or deletes each file in S3, or who sends each email, unless you pay for it. If the thief only copies or deletes the photos, this says nothing.
- **A theft from the same place.** If they get into the web server and use its key there, for files, everything looks normal. The same happens if they [fake its address](https://www.hunters.security/en/blog/hunters-research-detecting-obfuscated-attacker-ip-in-aws) from an AWS network of their own, or if the key has no fixed place, like one used by GitHub Actions.
- **A theft just after a false alarm.** For four hours, the same kind of thing with the same key does not set off the alert again.
- **A slow thief.** The signs of one theft add up if they come within seven days. After 90 days it forgets which key came from which, and "it is not over yet" only looks at keys switched off in the last 30.
- **Long ways round.** It goes back from each key to the one it came from, eight steps at most. If the thief makes a user through CloudFormation, or from a function or a server that uses a role you already had, that user starts a case of its own.
- **What one of your programs had made.** If a program that is not on the list of administrators makes a role or a password, and the thief changes it later, it stays in the name of that program. The same happens with an old key of yours that the thief switches on again: it did not come out of the stolen one. The guide says how to look for them.
- **A session stolen without its key**, from somebody's browser or from a server. The place a key is used from and how many different things it asks are only checked in long-lived keys, the ones that start with `AKIA`. In a session it only notices refusals, new users and keys, the logs and the services you never use. What the browser session of an administrator creates is taken as that person's work.
- **The place where the logs are kept.** It notices changes in CloudTrail, but not in the bucket where CloudTrail leaves the files.
- **IAM Identity Center.** A person added there can sign in to the account, and none of the searches looks at that service.
- **Several AWS accounts.** It is made for one. It only compares names, so if a user in another account has the same name as one of your administrators, it takes that user for the administrator.
- **What happens after the logs are stopped.** It notices that they were stopped. What comes next has to be looked for in AWS, and the guide says how.
- **It switches nothing off by itself.** It gives the commands and a person decides, because switching off the wrong key stops the website.

If you have an AWS account and nothing watching it, start with GuardDuty, which is Amazon's and is switched on with a few clicks. It also [joins several signs of one stolen key](https://docs.aws.amazon.com/guardduty/latest/ug/guardduty-attack-sequence-finding-types.html). This adds what each of your keys is for, and the list of keys, passwords, sessions and roles that came out of the stolen one, with what stops each of them. And if a program runs inside AWS or in GitHub Actions, it can use a role instead of a key.

There are bigger collections of rules for this, by [Splunk](https://github.com/splunk/security_content), [Elastic](https://github.com/elastic/detection-rules), [Sigma](https://github.com/SigmaHQ/sigma), [Panther](https://github.com/panther-labs/panther-analysis) and [Datadog](https://docs.datadoghq.com/security/default_rules/). They cover many attacks, and this only covers one.

## Who made this

[Fernando Irún](https://github.com/fernandoirun). I did a seven-month internship in cloud security, and I build agents and automations for small businesses at [Legium](https://legium.studio). Nothing here comes from that internship: it is all from public documentation and published reports.

It is written with Claude Code. I decide what it has to do, and the tests check that it does it.

MIT licence. The icons in the drawings are from [Lucide](https://lucide.dev) (ISC licence). Splunk is a trademark of Splunk LLC. This project is independent and is not endorsed by Splunk or by AWS.
