# Application sign-up

An application that takes sign-ups sends people to the provider's [sign-up page](#sign-up-page),
where the provider collects the password and proves the address; the application collects no
password itself. Sign-up is off by default: an operator lists the enabled registry key in
`AUTH_MANAGER_APPLICATION_REGISTRATION`, and once the application's access list is active, the list
must allow **Everyone**.

The provider no longer accepts identities created by an application. The former identity
registration API (`POST /api/application-identities`), where an application sent a password hash it
had collected, has been removed: no relying application used it. Identities it created earlier are
ordinary accounts and are unaffected; the migration
`2026_12_04_000001_drop_application_identity_registrations` drops its receipt table,
`application_identity_registrations`.

## Sign-up page

An application that takes sign-ups can send people to the provider instead of collecting a
password itself: `GET /sign-up/{application-key}`. The provider collects the password, proves
the address and records the admission; the application creates its own account when the person
first signs in (for example from the admissions read in
[application access lists](application-access-lists.md)).

The page answers only for an enabled application the operator listed in
`AUTH_MANAGER_APPLICATION_REGISTRATION` and, once its access list is active, whose list allows
**Everyone**. Every other key gets the same 404.

- **Not signed in:** the person gives an address and the provider emails a sign-up link there
  (subject "Finish signing up for …"). The page answers the same whether or not the address has
  an account. The link is an invitation marked `registration`, with no inviter, no roles and no
  code: opening it proves the address. With no account for the address, the person creates one
  (name and password; a passkey can be added afterwards); with one, they sign in to it and
  continue. Asking again for the same address replaces the pending link, and the link stops
  working if the application stops taking sign-ups.
- **Signed in:** the person signs up with that account at once, with no email.

Either way the person gets a person entry with source `registration` on the application's list
(or a direct grant without an active list), and their admission records `registration`. A deny
on the list still wins. Requests for a link are limited per client IP to five a minute and
`AUTH_MANAGER_SIGN_UP_PER_IP_PER_HOUR` (default 20) an hour, and links to one address to the
invitation limit per recipient per day.
