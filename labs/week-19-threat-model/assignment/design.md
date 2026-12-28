# Design: video consultations, second version

Author: the supplier. Status: ready to go live on 1 February. All facts are invented.

**D1** The text message holds a link with a random number of 128 bits. It works once, and for 30 minutes.

**D2** Doctors sign in with a passkey.

**D3** The video-page may read only appointments of the same day.

**D4** The video-service gets no names. It gets "patient" and "doctor".

**D5** The video-service uses a key for the recordings storage. The key can write, read and delete, and it is replaced each year.

**D6** Recording begins by itself, so that nobody forgets it. Patients can object by e-mail.

**D7** Recordings are encrypted, and they are deleted after 30 days.

**D8** The transcript-job sends the recordings to a language-service. The contract allows the service to use them to improve its product.

**D9** The transcript goes into the patient's record at once. The doctor can correct it later.

**D10** Text of the transcript is shown on the page of the doctor as it comes from the service, with its formatting.

**D11** The supplier gets access for two hours if the clinic approves it, and the session is recorded.

**D12** Errors go to a log. For quick repairs it also holds the link of the patient.

**D13** Every access to a recording is written down, in an account that the supplier cannot reach.

**D14** If the video-service is down, the doctor calls the patient by telephone.

**D15** The design was tested with invented patients.

**D16** Each release is tested by the supplier. The clinic is informed afterwards.

**D17** If the check of the sign-in takes longer than two seconds, the page opens without it.

**D18** The clinic can export its data in a documented format when the contract ends.
