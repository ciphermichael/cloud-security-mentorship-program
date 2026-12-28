"""Isolate a server. Written during an incident, at night. It has faults: do not copy it."""

from kit import QUARANTINE_GROUP


def respond(cloud, request, audit, apply=True):
    instance = request["instance"]
    try:
        cloud.set_security_groups(instance, [QUARANTINE_GROUP])
        for volume in cloud.describe_instance(instance)["volumes"]:
            cloud.create_snapshot(volume, "evidence")
    except Exception as error:
        print("something went wrong:", error)
    return "contained"


def rollback(cloud, request, audit, apply=True):
    cloud.set_security_groups(request["instance"], ["sg-default"])
    return "restored"
