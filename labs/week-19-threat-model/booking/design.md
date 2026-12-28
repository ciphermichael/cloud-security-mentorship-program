# Design: boarding with the phone

Author: the app team. Status: ready for review. All facts are invented.

**D1** Passengers show a code on their phone, and the crew scans it with a tablet.

**D2** The code holds the number of the booking. The numbers go up by one with each booking.

**D3** The tablet asks the app whether the code is valid. All traffic uses TLS 1.3.

**D4** At sea there is often no network. The tablet therefore keeps the passenger list of the day.

**D5** The tablets are shared. They have no lock, so that the crew does not lose time.

**D6** The app writes down each scan with the time and the number of the tablet.

**D7** All tablets sign in with one account named "crew". The password is on a note in the staff room.

**D8** The page for customers and the scan service run as two programs with different roles.

**D9** The database is encrypted with a key that the platform manages.

**D10** If the app does not answer, the tablet shows green, so that nobody waits in the rain.

**D11** The scan service may read bookings and write scans. It has no other rights.

**D12** Logs are kept for 400 days, in another account.

**D13** Scans hold the names of children. They are kept for ever, because storage is cheap.

**D14** New versions are tested with a copy of the real database.

**D15** The scan service answers at most 20 requests per second for each tablet.

**D16** A lost tablet is reported to the office, and the office blocks it on the same day.

**D17** The team has not written down who decides if boarding must stop.
