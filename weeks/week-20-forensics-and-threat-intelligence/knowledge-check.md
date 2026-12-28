# Knowledge check

Answer all ten questions before opening the answers. Seven correct is a pass. Review the theory section for any you miss.

## Multiple choice

**1.** What do you collect first from a running container?

- A. The log archive of last year
- B. The snapshot of the database
- C. Connections and running programs
- D. The invoice of the cloud provider

**2.** The checksum of a log file is the same as in your manifest. What does this prove?

- A. The attacker did not change the log
- B. The file did not change since you calculated the checksum
- C. The clock was right
- D. The log is complete

**3.** The trail and the alarm system show the same call. The alarm system gets its events from the trail. How many independent sources are this?

- A. One
- B. Two
- C. Three, with the digest
- D. None

**4.** A feed answers with an error. What do you write?

- A. Clean
- B. Harmless
- C. Unknown, with the name of the feed
- D. Nothing, because it confuses the reader

**5.** Who may read a message with `TLP:AMBER+STRICT`?

- A. Everybody in the industry
- B. Your organisation and its clients
- C. Only your own organisation, if they need it
- D. Everybody

## Short answers

**6.** A web log shows `03:02:11` without a zone, and the server is one hour ahead of UTC. Its clock was 20 seconds slow. What is the time in UTC?

**7.** Why is "a shell started in a container" a weak rule, and what makes it better?

## Scenarios

**8.** The log of one hour is gone. The metrics show that 1.9 GB were read in this hour. The manager wants to write, "There is no evidence that customer data was stolen." What do you suggest?

**9.** At night, a colleague wants to stop the attacked container at once. Data is still flowing out. What do you recommend, and what do you lose?

## Troubleshooting

**10.** In your timeline, an answer comes before its question. Name three causes.

## Answers

<details>
<summary>Show answers and explanations</summary>

1. **C.** They disappear when the container stops. The archive will still be there tomorrow.
2. **B.** Nothing more. For the time before, you need a digest or a copy in another place.
3. **A.** A mistake or a change in the trail is in both. A sensor on the server is a second source.
4. **C.** The reader must know that this question has no answer yet. Then ask again.
5. **C.** Without `+STRICT`, clients who need it may also read it.
6. 02:02:31 UTC. Take away one hour, and add the 20 seconds that the clock was behind.
7. Health checks and maintenance also start shells. Look at the parent: a web server has no reason to start one.
8. For example: "In this hour, 1.9 GB of customer data were read. The log that would show the reader was deleted. We must assume that the data was stolen, and we treat the case like this." Let a lawyer look at the duties to report it.
9. Cut the network first, if this takes only a moment, and keep the container running. Then the memory can still be collected. If this is not possible, stop it: people come before evidence. You lose memory, connections and temporary files, and you write this down.
10. A missing or wrong zone, a clock that is wrong, and a time that means something else, for example the end of the request or the start of an hour. Two events in the same second can also have the wrong order.

</details>
