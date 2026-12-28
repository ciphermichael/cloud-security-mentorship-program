# Troubleshooting

Start with the exact error text. Search for it on this page before you change anything.

## The model

| Symptom | Cause | Fix |
| --- | --- | --- |
| `error: Expecting ',' delimiter` | The file is not valid JSON | The message names the line. Often a comma is missing, or there is one too many at the end of a list. |
| `error: 'zone' is missing or unknown in the model` | A field is missing in one element | Compare with the elements that were there |
| `error: 'x' is missing or unknown in the model` | A flow uses a name that is not in `elements` | Use the names in bold |
| `read paragraph 5 again` although you have the arrow | It goes in the other direction | An arrow follows the data, and not the question |
| `your own side is only one zone` | Everything is in "cloud" | Which of your programs speaks with strangers? It gets its own zone. |
| `nothing about f7, ...` | This arrow crosses a boundary and has no threat | Ask the six questions there |
| `nearly everything has the same risk` | You did not compare | Which one would you repair first, if you had one day? |
| `t3 is too large to accept` | Likelihood times impact is 6 or more | Reduce or avoid it. If you think that it is smaller, change the number and write down why. |

## The diagram

| Symptom | Cause | Fix |
| --- | --- | --- |
| GitHub shows text and no picture | The block does not begin with ```` ```mermaid ```` | Add the word after the three signs |
| `Parse error` in the picture | A zone or a name holds quotation marks or brackets | Use simple words |

## The review

| Symptom | Cause | Fix |
| --- | --- | --- |
| `6 of 7 faults found` | One is not technical, or it is a sentence that sounds friendly | Read each statement with the question, "And on a bad day?" |
| `The other reviewer did not report: D9` | A second opinion | Defend it with a harm, or remove it. Up to two are fine. |
| `the design has no statement` | A typing mistake in the number | Use the form `D7` |
| `Harm or proposal is too short` | Fewer than 25 characters | Write who is harmed, and what the team can do |
| Words are in the wrong column | A comma in your text | Put the text in quotation marks |

If you are still stuck, open an issue with the command, the full error and what you have tried.
