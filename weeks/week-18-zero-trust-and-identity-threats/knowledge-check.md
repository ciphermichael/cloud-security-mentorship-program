# Knowledge check

Answer all ten questions before opening the answers. Seven correct is a pass. Review the theory section for any you miss.

## Multiple choice

**1.** Which sentence describes Zero Trust best?

- A. Nobody in the company can be trusted
- B. A product that replaces the VPN
- C. The network alone gives no right, and each access is decided with current facts
- D. Every user needs a longer password

**2.** The service that knows the state of devices does not answer. A person wants to read customer data. What does a decision that fails closed do?

- A. Allows it, because nothing bad is known
- B. Denies it, and writes the reason down
- C. Waits until the service answers
- D. Asks the person whether the device is good

**3.** Which second factor also protects on a false sign-in page?

- A. A code by text message
- B. A code from an app
- C. A prompt on the phone
- D. A passkey

**4.** A user gets eight prompts in five minutes and then accepts one. What is the most likely reason?

- A. The phone has no signal
- B. Push fatigue: somebody already has the password
- C. A new telephone
- D. A mistake in the clock

**5.** Which of these is a sign of a stolen session?

- A. The same session on two different devices
- B. A new session every morning
- C. The same phone in two networks
- D. A sign-in with a passkey

## Short answers

**6.** Why should the time of a powerful role begin with the approval, and end by itself?

**7.** An AWS policy denies actions if `aws:MultiFactorAuthPresent` is `false`. Why can a request with an old access key still pass?

## Scenarios

**8.** The manager wants an emergency account that raises no alarm, "because it annoys people at night". What do you answer?

**9.** A new rule for impossible travel gives forty alarms each day, and all come from the VPN. What do you do, and what do you write down?

## Troubleshooting

**10.** You disabled an account, but the person can still read mail for some time. Why, and what do you check?

## Answers

<details>
<summary>Show answers and explanations</summary>

1. **C.** It is about decisions, and not about products or bad people.
2. **B.** Not knowing is a reason to deny. There should be a planned way for emergencies.
3. **D.** It is bound to the address of the real site. Codes and prompts can be passed on.
4. **B.** The prompts begin after a correct password. End the sessions and change the password.
5. **A.** A session belongs to one browser on one device. A phone that changes its network keeps its device.
6. Otherwise waiting uses up the time, and people ask for longer roles. It ends by itself because people forget, and a forgotten role helps an attacker.
7. The key is missing in such a request, so `Bool` with `false` does not match and the denial has no effect. Use `BoolIfExists` for the denial, and remove old keys.
8. The alarm is the reason why the account is acceptable. Use it rarely, test it every 90 days with a planned alarm, and repair the reasons why people need it at night.
9. Leave out the addresses of the VPN, from a list that somebody maintains. Write down that an attacker who uses the VPN is now invisible to this rule, and cover this with another one.
10. The token that was given out is still valid, and not every service asks again. End the sessions, check whether the service supports continuous access evaluation, and measure how long it takes.

</details>
