# The booking system, as the team describes it

The names in **bold** are the names for your model.

1. A **customer** opens the **web** page in a browser and books a ferry. The page sends the booking to the **app**. Customers sign in with a password.
2. The **app** keeps bookings with names, telephone numbers and car numbers in the **database**.
3. To pay, the **app** sends the price to the **payment-provider**, another company. When the customer has paid, the **payment-provider** calls the **app** with the message "paid". The address for this call is on the internet.
4. The **support** desk uses the same **web** page as the customers. If a member of the desk signs in, the page shows more buttons, for example "change booking".
5. Each night, a **report-job** reads the **database** and puts a list of all passengers of the next day into the **storage**. The **crew** opens the list with a link. The link holds a long number and works without signing in.
6. The **pipeline** puts new versions of the **app** into the cloud. It can change everything in the account.
