**[Leer en español](README.es.md)**

# stolen-aws-keys

[![ci](https://github.com/fernandoirun/stolen-aws-keys/actions/workflows/ci.yml/badge.svg)](https://github.com/fernandoirun/stolen-aws-keys/actions/workflows/ci.yml)

An app for Splunk Enterprise for when somebody steals one of your AWS keys. Switching the key off doesn't get the thief out, because by then they can have a new user with its own key or a session that lasts 36 hours. The app notices the theft, follows the users, keys and sessions that came out of it and gives you the commands to switch them off.

I've tried it with thefts I made up and one that Splunk staged for a competition, but it has never watched a real AWS account.

<picture>
  <source media="(min-width: 601px) and (prefers-color-scheme: dark)" srcset="docs/images/family-en-dark.png">
  <source media="(max-width: 600px) and (prefers-color-scheme: dark)" srcset="docs/images/family-en-dark-mobile.png">
  <source media="(max-width: 600px)" srcset="docs/images/family-en-light-mobile.png">
  <img src="docs/images/family-en-light.png" alt="Out of the stolen photo key come a 36-hour session and a new administrator, support-aws, with its own key and password, and everything ends up in one case.">
</picture>

## The theft in the example

The website of Lumen Electrical, an invented company, has a key to save the customers' photos. Nobody limited it, so it can create users too, and somebody publishes a Docker image with the key inside.

| Minute | What happens |
|---|---|
| 0 | A program that hunts for keys tries it and it works |
| 5 | It asks for a 36-hour session (`GetFederationToken`) |
| 6 | It creates `support-aws`, an administrator with a key and a password |
| 14 | It tries to stop the logs (`StopLogging`), but a rule of the organisation doesn't let it |
| 19 | It tries to start large servers in Sydney and São Paulo |
| 22 | It uses an AI model that the company pays for (`Converse`) |
| 29 | Whoever is on call switches off the stolen key, and only that one |
| 38 | The session and the new user are still working |

I made up the order and the minutes, but the steps come from published reports of real thefts, like these by [Datadog](https://securitylabs.datadoghq.com/articles/tales-from-the-cloud-trenches-the-attacker-doth-persist-too-much/) and [Sysdig](https://www.sysdig.com/blog/ai-assisted-cloud-intrusion-achieves-admin-access-in-8-minutes).

For minute 38 there's a report, **What to switch off**, that gives these four commands:

```text
aws iam update-access-key --user-name web-photos --access-key-id AKIAWEBPHOTOSEXAMPLE --status Inactive
aws iam put-user-policy --user-name web-photos --policy-name RevokeOldSessions --policy-document file://revoke-before-now.json
aws iam update-access-key --user-name support-aws --access-key-id AKIATHIEFMADEEXAMPLE --status Inactive
aws iam attach-user-policy --user-name support-aws --policy-arn arn:aws:iam::aws:policy/AWSDenyAll
```

The second one cuts the sessions asked for with the stolen key. The JSON file it needs and the order are in [the on-call guide](docs/runbook.md). I've only checked the commands against the AWS CLI reference.

This is the start of the case in Splunk, and in yellow are the calls from an address that isn't written down for that key:

![Table in Splunk with the first calls of the case in order, from the ones of the web server to the StopLogging of support-aws, which says AccessDenied.](docs/images/everything-it-did.png)

## How it works

<picture>
  <source media="(min-width: 601px) and (prefers-color-scheme: dark)" srcset="docs/images/flow-en-dark.png">
  <source media="(max-width: 600px) and (prefers-color-scheme: dark)" srcset="docs/images/flow-en-dark-mobile.png">
  <source media="(max-width: 600px)" srcset="docs/images/flow-en-light-mobile.png">
  <img src="docs/images/flow-en-light.png" alt="CloudTrail and the key register feed seven searches, each one leaves a line with a weight, and one case per theft goes off when the weights add up to two.">
</picture>

First you write down what each key is for in [a CSV](app/lookups/key_register.csv). With hundreds of keys I wouldn't do it like this:

```csv
access_key_id,iam_user,job,services,fixed_place
AKIAWEBPHOTOSEXAMPLE,web-photos,The website saves customers' photos,s3,yes
AKIASPAREKEYSEXAMPLE,old-invoices,decoy,,no
```

The photo key is only used from the web server, which is written down too, so one call from another address is enough for the alert and there's no need to spend weeks learning what is normal. The second key is a decoy that no program uses.

The theft above sets off five of the seven searches that run every five minutes, and nobody on call wants five messages about the same thing. Each search leaves a line with a weight of 1 or 2 and [a single alert](alerts/one-case-per-theft) goes off when the different signs of one theft add up to two. One strong sign is enough. A weak one needs another of a different kind.

| Search | What it notices |
|---|---|
| [Outside its job](signals/outside-its-job) | The decoy, a key nobody wrote down, or one used from another place or for something else |
| [Found by others](signals/found-by-others) | AWS or GitHub have found the key |
| [The logs were touched](signals/logs-off) | CloudTrail or GuardDuty stopped, deleted or changed |
| [Looking around](signals/looking-around) | Many different questions or refusals in an hour |
| [A new way in](signals/new-way-in) | Somebody who isn't an administrator makes users, keys or roles, or asks for a session |
| [Something we never use](signals/never-used-here) | A change in a service or a region where the company has nothing |
| [It is not over yet](signals/not-over-yet) | Something that came out of the key works after switching it off |

By my calculations the first alert should come about ten minutes after the thief's first call. Then it stays quiet for four hours about the same signs on the same key. It used to be seven days, and with a false alarm on Monday you could be robbed on Thursday and hear nothing. There's also [another alert](alerts/logs-went-quiet) for when the newest log is more than an hour old.

### Keys that come from other keys

CloudTrail writes down which key created which. [`family`](family) keeps that list and the alert follows it back to the stolen key, so whatever `support-aws` does in Sydney ends up in the case of the photo key.

In the theft that Splunk staged, from 2018, the leaked key only made 9 of the 646 calls and all the rest came from the session it asked for.

This search had a bug that the tests didn't catch. When a call goes well, the Splunk add-on for AWS writes `success` in the error field, and the search took it for an error, so with real logs the list would have come out empty.

## Try it

You don't need AWS, only Ubuntu on Intel or AMD, Docker, Python 3.11 or newer and pipx. **`start.sh` accepts Splunk's licence and its [General Terms](https://www.splunk.com/en_us/legal/splunk-general-terms.html) in your name.**

```bash
git clone https://github.com/fernandoirun/stolen-aws-keys
cd stolen-aws-keys
export SPLUNK_PASSWORD='one-you-make-up'
./tests/start.sh
pipx run --spec pytest pytest tests/test_theft.py
```

About twenty minutes later the case is at `http://localhost:8000`, in the Key Watch app, with the user `admin`.

## Install it in your Splunk

You need Splunk Enterprise with CloudTrail already coming in. By default Splunk only reads the fields in the first 5,000 characters of each event and doesn't tell you. Raise [that limit](tests/lab/default/limits.conf) first.

1. In [`macros.conf`](app/default/macros.conf), change where CloudTrail is, who administers users (whoever is on call too) and how long a silence can last.
2. In [`app/lookups`](app/lookups), fill in `key_register.csv` with your keys, `key_places.csv` with where they are used from, and `what_we_use.csv` with your services and regions. When a key is going to use a new service, add it to the first and the third before.
3. Create the `key_watch` index, install the `app` folder as `key_watch` and choose where **One case per theft** and **The logs went quiet** go. If you reinstall, keep the `lookups/key_family.csv` on the server.

## Tests

On every change, CI starts a clean Splunk Enterprise 10.4.6 and runs [161 invented cases](tests/test_searches.py), thefts and ordinary days, and [a full run](tests/test_theft.py) with two thefts at once. It also [breaks the searches on purpose](tests/spoil.py), 169 mistakes one at a time, and some test has to notice each one.

[The 2018 theft](tests/test_bots.py) gives one case, the leaked key, but first I had to write down the key that Splunk itself reads the account with, because it came out as a second case.

I don't know how often "looking around" would be wrong in a real company. In [18,298 events](tests/outside.json) from Splunk's own test accounts it picked out two security scanners, and also an administrator building a lab with Terraform.

## What it doesn't see

If the thief only copies or deletes photos nothing goes off, because CloudTrail doesn't record that unless you pay for it. A theft from inside the web server looks normal, and so does one with a key that has no fixed place, like the one GitHub Actions uses, if it only does its usual job. If they steal a session without its key, from a browser for example, it notices much less.

It's made for one AWS account and doesn't look at IAM Identity Center or at the bucket where CloudTrail leaves the files. A user made with CloudFormation, or from a server with a role you already had, starts a case of its own.

It doesn't switch anything off by itself either. Somebody has to run the commands, because with the wrong key the website would stop.

If nothing is watching your account today I'd start with GuardDuty, which is a few clicks and also [joins several signs of one stolen key](https://docs.aws.amazon.com/guardduty/latest/ug/guardduty-attack-sequence-finding-types.html).

## Who made this

[Fernando Irún](https://github.com/fernandoirun). I did a seven-month internship between cloud security and the SOC, and nothing here comes from it. Now I build agents and automations for small businesses at [Legium](https://legium.studio).

MIT licence. Icons by [Lucide](https://lucide.dev) (ISC licence). Splunk is a trademark of Splunk LLC, and neither Splunk nor AWS endorses this.
