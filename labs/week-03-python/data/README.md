# Sample sign-ins

`signins.jsonl` holds synthetic sign-in events, one JSON object on each line. People and addresses are fictional, and the addresses come from ranges reserved for documentation. Two lines are damaged on purpose.

| Field | Type | Meaning |
| --- | --- | --- |
| `time` | Text | ISO 8601 time with a time zone |
| `user` | Text | The account named in the attempt. Anyone can type anything here. |
| `ip` | Text | Where the attempt came from |
| `success` | True or false | Whether the sign-in worked |
