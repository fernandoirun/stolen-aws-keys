"""Turn a short description of what somebody did into the records CloudTrail would have written.

    {"as": "web-photos", "do": "iam:ListUsers", "from": "192.0.2.66", "refused": "AccessDenied", "ago": 12}

"as" is somebody from identities.json, "ago" is in minutes and can have decimals. Everything left out is filled in
as on an ordinary day. test_shapes.py compares the result with records from real accounts.
"""

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from uuid import NAMESPACE_URL, uuid5

IDENTITIES = json.loads((Path(__file__).resolve().parent / "identities.json").read_text(encoding="utf-8"))
ACCOUNT = "111122223333"
GLOBAL = {"iam": "us-east-1", "cloudfront": "us-east-1"}
READS = ("Get", "List", "Describe", "Lookup", "Head")


def identity(who: dict, name: str, started: datetime) -> dict:
    if who["type"] == "AWSService":
        return {"type": "AWSService", "invokedBy": who["by"]}
    if "record" in who:  # somebody from outside, who has no key of ours
        return {"type": who["type"]} | who["record"]
    if who["type"] == "Root":
        arn = f"arn:aws:iam::{ACCOUNT}:root"
        return {"type": "Root", "principalId": ACCOUNT, "arn": arn, "accountId": ACCOUNT, "accessKeyId": who["key"]}
    session = {"attributes": {"creationDate": f"{started:%Y-%m-%dT%H:%M:%SZ}", "mfaAuthenticated": "false"}}
    if who["type"] == "IAMUser":
        user = who.get("user", name)
        found = {
            "type": "IAMUser",
            "principalId": "AIDAEXAMPLE" + uuid5(NAMESPACE_URL, user).hex[:10].upper(),
            "arn": f"arn:aws:iam::{ACCOUNT}:user/{user}",
            "accountId": ACCOUNT,
            "accessKeyId": who["key"],
            "userName": user,
        }
        return found | ({"sessionContext": session} if who["key"].startswith("ASIA") else {})
    issuer, kind = (who["user"], "User") if who["type"] == "FederatedUser" else (who["role"], "Role")
    session["sessionIssuer"] = {
        "type": kind,
        "principalId": "AROAEXAMPLE" + uuid5(NAMESPACE_URL, issuer).hex[:10].upper(),
        "arn": f"arn:aws:iam::{ACCOUNT}:{kind.lower()}/{issuer}",
        "accountId": ACCOUNT,
        "userName": issuer,
    }
    path = f"federated-user/{name}" if who["type"] == "FederatedUser" else f"assumed-role/{issuer}/{name}"
    return {
        "type": who["type"],
        "principalId": f"{session['sessionIssuer']['principalId']}:{name}",
        "arn": f"arn:aws:sts::{ACCOUNT}:{path}",
        "accountId": ACCOUNT,
        "accessKeyId": who["key"],
        "sessionContext": session,
    }


def record(call: dict, now: datetime, number: str) -> dict:
    who = IDENTITIES[call["as"]] | call.get("identity", {})
    service, name = call["do"].split(":")
    when = now - timedelta(minutes=call.get("ago", 5))
    region = call.get("region") or GLOBAL.get(service, "eu-west-1")
    made = {
        "eventVersion": "1.11",
        "userIdentity": identity(who, call["as"], when - timedelta(minutes=30)),
        "eventTime": f"{when:%Y-%m-%dT%H:%M:%SZ}",
        "eventSource": f"{service}.amazonaws.com",
        "eventName": name,
        "awsRegion": region,
        "sourceIPAddress": call.get("from") or who.get("from") or who["by"],
        "userAgent": call.get("with") or who.get("with") or who["by"],
        "requestParameters": call.get("asked"),
        "responseElements": None if "refused" in call else call.get("got"),
        "requestID": str(uuid5(NAMESPACE_URL, f"request {number}")),
        "eventID": str(uuid5(NAMESPACE_URL, f"event {number}")),
        "readOnly": name.startswith(READS),
        "eventType": call.get("type", "AwsApiCall"),
        "managementEvent": True,
        "recipientAccountId": ACCOUNT,
        "eventCategory": "Management",
    }
    if "invoked_by" in call:
        made["userIdentity"]["invokedBy"] = call["invoked_by"]
    if "refused" in call:
        made["errorCode"] = call["refused"]
        made["errorMessage"] = f"User: {made['userIdentity'].get('arn')} is not authorized to perform: {service}:{name}"
    return made


def records(calls: list[dict], now: datetime | None = None, label: str = "") -> list[dict]:
    """ "each" stands for the same thing done once with every name in the list."""
    now = now or datetime.now(UTC)
    whole = [call | {"do": do} for call in calls for do in call.get("each", [call.get("do")])]
    return [record(call, now, f"{label} {n}") for n, call in enumerate(whole)]
