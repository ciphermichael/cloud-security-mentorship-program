# The five controls of the clinic

The assessment covers 28 December 2026. **Population** is the number of things that the control must hold for.

| Id | Control | Population | It fails for |
| --- | --- | --- | --- |
| `leavers` | People who have left have no enabled account | People whose last working day is over | The **accounts** that are still enabled |
| `access-review` | In each quarter, somebody who does not own the system reviews its administrator rights | All systems, for the fourth quarter of 2026 | Systems without a valid review |
| `restore` | A restore was tested with success in the last 180 days | Systems with personal data | Systems without such a test |
| `encryption` | Every database is encrypted | All cloud accounts | Databases that are not encrypted |
| `log-retention` | Logs are kept for at least 365 days | All cloud accounts | Cloud accounts that keep them for less |

If evidence is missing for a part of the population, name the part in `gaps`.

The status is one of `pass`, `fail` or `not assessed`, as in the lab.
