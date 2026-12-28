# Video consultations, as the supplier describes them

The names in **bold** are the names for your model.

1. A **patient** gets a text message with a link and opens the **video-page**. The link holds the number of the appointment.
2. The **doctor** opens the same **video-page** with the account of the clinic.
3. The **video-page** asks the **appointments** program for the name and the time. It reads them from the **clinic-database**, which also holds the letters of the patients.
4. Picture and sound go through the **video-service** of another company. The **video-page** gives it the names of both people, so that they can be shown.
5. If both agree, the **video-service** records the consultation and puts the file into the **recordings** storage of the clinic. For this it has a key that never ends.
6. The **transcript-job** reads the **recordings** and sends them to a **language-service** on the internet, which writes down what was said. The text goes into the **clinic-database**.
7. The **supplier** repairs problems. For this they can sign in to **appointments** as an administrator, at any time.
