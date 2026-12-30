# Mail delivery and bounces

The provider sends eight kinds of email itself, synchronously, on the default mailer:

| Kind | Sent by | About |
|---|---|---|
| `access_invitation` | an invitation from an access page, an application's own invitation, an invite code, a sign-up link | the invitation |
| `invitation_code` | the one-time code that proves an invited address before an account is created | the invitation |
| `email_proof` | **Email a confirmation link** in directory administration | the account |
| `password_reset_confirmation` | **Email a password reset link** in directory administration, and self-service password reset | the account |
| `impersonation_notice` | the notice that an administrator started a [view as](impersonation.md) session | the account |
| `suspicious_sign_in_notice` | the notice after a person reported an emailed sign-in code ([account security](account-security.md)) | the account |
| `automatic_link_notice` | the notice that a Google Workspace identity was linked to the account at its first sign-in ([automatic linking](federation.md#automatic-linking)) | the account |
| `passkey_added_notice` | the notice that a passkey was added ([account security](account-security.md#passkeys-and-return-destinations)) | the account |

Every one a transport accepts is recorded in `outbound_mail_messages`, so the mail provider can
later say whether it arrived. Nothing else about sending changes: a send the transport refuses is
handled exactly as before and records nothing. The notice the provider mails after a password has
been reset is not recorded: it goes to an address that has just proved it receives mail.

### Mail the shared sign-in library sends

The shared sign-in library (`bherila/auth-laravel` 0.32.10 or later) sends some mail itself and
reports each message it handed to a transport with its `AuthMailSent` event: the kind, the account's
id and the transport's message id, never an address, code, link or token (its `docs/sent-mail.md`).
The provider records each one the same way, under the library's kind name:

| Kind | Message | Sent here |
|---|---|---|
| `sign_in_code` | the emailed second factor: the one-time code and its confirm and report links | yes: after a password, for code-only sign-in, and on a resend |
| `password_reset_link` | the library's own password reset link | no: the provider's reset sends `password_reset_confirmation` itself |
| `password_reset_notice` | the library's notice after such a reset | no, for the same reason |
| `password_changed_notice` | the library's notice after a signed-in password change | no: the provider's account settings change the password |

In practice the new rows are sign-in codes. The other three are recorded only if the library's own
reset or password-change routes ever send mail for the provider's accounts. All four are mail about
the account's own address. The recorder reads the account by the event's id for the address hash,
writes on the provider's connection, and reports and swallows any failure: a sign-in never fails
because its code could not be recorded. A message for an account that no longer exists, or of a kind
the library adds later, is not recorded.

## What is recorded

One row per accepted message:

- `kind`, and a link to the invitation (`access_invitation_id`) or the account (`user_id`) it was
  about. `AccessInvitation::latestMail()` is the invitation's newest message of any kind: its
  delivery state now. A resend makes a new latest message.
- `message_id`: the Message-ID the transport reported, without angle brackets and in lower case, so
  the value the mail provider's feedback quotes back matches it. Brevo's API transport reports the
  `messageId` Brevo returned for the send. Laravel's `ses` and `ses-v2` mailers report the
  Message-ID header of the message they submitted, not the id SES assigned; SES quotes that header
  back, so its feedback matches too ([below](#amazon-ses-feedback-endpoint)).
- `recipient_hash`: a SHA-256 of the normalized recipient address. **The address itself is not
  stored**; the hash only tells whether a bounce concerns the address an account has now.
- `state`, `bounce_type`, `bounce_reason` and `state_changed_at`, below.

### States

| State | Means |
|---|---|
| `sent_to_provider` | The transport accepted the message. A statement about a conversation with the mail provider, never about a mailbox. |
| `delivered` | The mail provider says a receiving server accepted it. |
| `bounced` | It did not arrive. `bounce_type` is `hard` (the address does not work, or the provider will not send to it again) or `soft` (it may arrive on another attempt). |
| `complained` | The recipient reported it as spam. It did arrive. |

Only provider feedback moves a message past `sent_to_provider`. Feedback arrives late, repeated and
out of order, so a claim replaces the stored one only when it ranks higher:
`sent_to_provider` < `delivered` < soft `bounced` < hard `bounced` < `complained`. A late
`delivered` never hides a bounce, a replay changes nothing, and a hard bounce replaces a soft one.

`bounce_reason` is the mail service's text: valid UTF-8, with control, format (including
bidirectional overrides), line and paragraph separator and surrogate code points removed,
whitespace collapsed, email addresses replaced by `[address]`, at most 500 code points, and null
when nothing is left. It is third-party plain text, always rendered escaped, never as HTML.

### Where feedback does not reach

Feedback comes from two mail services: Brevo, for mail sent through its API, and Amazon SES, for
mail sent through it with SNS feedback configured. **Messages that go out through the SMTP leg of the
`hybrid` mailer (after the Brevo API failed), through `MAIL_MAILER=smtp`, or through any embedded
host mailer that is neither Brevo's API transport nor SES receive no feedback and stay at
`sent_to_provider`.** That is an honest "no news", not a delivery.
Brevo reports only on messages sent through its API, and only a Message-ID Brevo itself returned
can be matched to its events. An SMTP transport reports the Message-ID header the sending library
generated, or a queue id from the server's `250` reply (Postfix's `queued as …`), and Brevo's events
quote neither. This holds for the provider's own mail and the sign-in library's alike: both record
the id the transport reported.

Mail sent through Laravel's `ses` or `ses-v2` mailer (an embedded host's, typically) records the
Message-ID header the mailer generated, not Amazon's message id. SES events carry both, so they
match once the [SES feedback endpoint](#amazon-ses-feedback-endpoint) is configured; until then
nothing there moves past `sent_to_provider`. Mail sent to SES over SMTP is matched the same way, by
its Message-ID header.

Embedded, the provider's own mail and the sign-in library's mail for the provider's sign-in are
recorded the same way as standalone, through the host's default mailer, on the provider's connection
and table prefix. Mail the host sends, including codes the same library mails for the host's own
sign-in outside the provider's mount, is not the provider's record: it is not recorded, and its
feedback is acknowledged and ignored as an unknown Message-ID.

## Brevo feedback endpoint

`POST /api/mail-feedback/brevo`; embedded, `POST /<prefix>/api/mail-feedback/brevo` under the
[mount prefix](embedded-mode.md) (`/auth/api/mail-feedback/brevo` by default). No session or
CSRF token; throttled to 120 requests a minute per client IP. Embedded, it runs in the provider's
database context and sees only the provider's own `outbound_mail_messages`.

**Brevo signs nothing**, so the endpoint is authenticated by a shared token,
`BREVO_WEBHOOK_TOKEN` (embedded: the same variable, read into
`auth-manager-embedded.brevo_webhook_token`, never from the host's `services` configuration),
compared in constant time. It is accepted as `Authorization: Bearer <token>`
or as a `token` query parameter. Where the webhook can be given bearer authentication (Brevo's
webhook API has an `auth` setting), prefer that and keep the token out of the URL; otherwise put it
in the URL. A token in the URL sits in Brevo's configuration and may appear in access logs on both
sides, so use a long random value used for nothing else, and rotate it by changing both ends.

| Request | Answer |
|---|---|
| `BREVO_WEBHOOK_TOKEN` unset or empty | `404`: the endpoint does not exist |
| token missing or wrong | `403` |
| authenticated | `200` `{"status":"ok","applied":n,"ignored":m}`, always |

An authenticated batch always answers 200, because Brevo redelivers a whole batch on any error.
Brevo's single event object, a list of events (batched webhooks) and `{"events": [...]}` are all
accepted; entries without an event name are dropped. Feedback is matched **by Message-ID only**,
never by address: the same address can hold several invitations and an account. An event for a
Message-ID this provider has no row for (another sender on the same Brevo account, which includes
the host's own mail when embedded, or a restored database) is acknowledged and ignored, and so is anything unmapped. Nothing about an ignored event is
stored.

| Brevo event | State |
|---|---|
| `delivered` | `delivered` |
| `hardBounce`, `invalid_email`, `blocked` | `bounced`, hard. `blocked` means Brevo refused to send to the address (an earlier hard bounce, complaint or unsubscribe), so it needs fixing as much as a hard bounce does. |
| `softBounce`, `error` | `bounced`, soft. It did not arrive, and may on another attempt. |
| `spam` | `complained` |
| `request`, `deferred` | ignored: still in flight, and the transport already recorded that Brevo took it |
| `unsubscribed` | ignored: not a delivery fact |
| `opened`, `unique_opened`, `proxy_open`, `click`, `unique_click` and other engagement events | ignored and not stored: this provider does not measure engagement |

Brevo spells event names both ways (`hardBounce`, `hard_bounce`); both are accepted.

### Configuring Brevo

1. Generate a token and set it on the instance, then rebuild the configuration cache:
   `BREVO_WEBHOOK_TOKEN=$(php -r 'echo bin2hex(random_bytes(32));')`.
2. In Brevo, add a **transactional** webhook (in the account's transactional settings; the menu
   wording may differ) with the URL `https://id.example.test/api/mail-feedback/brevo?token=<token>`,
   using the instance's own origin (embedded: `https://app.example.test/auth/api/mail-feedback/brevo?token=<token>`,
   the host's origin and the mount prefix), or the URL without `?token=` and bearer authentication with the
   same token.
3. Choose the events delivered, hard bounce, soft bounce, blocked, invalid email, error and spam
   (complaint). Deferred is harmless but ignored. Leave opens, clicks and unsubscribes off: they are
   ignored anyway.
4. Send yourself a confirmation link from directory administration and check that the message moves
   to `delivered` (or use Brevo's test-event button: an unknown Message-ID answers 200 and changes
   nothing).

## Amazon SES feedback endpoint

`POST /api/mail-feedback/ses`; embedded, `POST /<prefix>/api/mail-feedback/ses` under the
[mount prefix](embedded-mode.md) (`/auth/api/mail-feedback/ses` by default). It takes Amazon SNS
HTTPS notifications carrying SES events. No session or CSRF token; throttled to 120 requests a
minute per client IP, as the Brevo endpoint is. Embedded, it runs in the provider's database
context and sees only the provider's own `outbound_mail_messages`.

**Authenticated by SNS itself, not by a shared token.** `SES_FEEDBACK_TOPIC_ARNS` lists the SNS
topic ARNs accepted, exactly, comma-separated (embedded: the same variable, read into
`auth-manager-embedded.ses_feedback_topic_arns`, never from the host's `services` configuration).
For each request, in this order:

1. The body must be an SNS message (`Type` `Notification`, `SubscriptionConfirmation` or
   `UnsubscribeConfirmation`, agreeing with SNS's `x-amz-sns-message-type` header). SNS **raw message
   delivery** must stay off: a raw body carries no signature and is refused.
2. Its `TopicArn` must be on the allow-list. Checked before anything is fetched, so a request for
   any other topic costs nothing.
3. Its signature must be SNS's: `SignatureVersion` 1 (RSA with SHA1) or 2 (SHA256) over the
   fields SNS signs, checked with the certificate at `SigningCertURL`. That URL is trusted only when
   it is `https`, on an SNS host (`sns.<region>.amazonaws.com`, or `.amazonaws.com.cn`), with no
   credentials or other port, and ends in `.pem`; anything else is refused without a request. The
   certificate is fetched without following redirects and cached for a day.

| Request | Answer |
|---|---|
| `SES_FEEDBACK_TOPIC_ARNS` unset or empty | `404`: the endpoint does not exist |
| not an SNS message, or raw message delivery | `400` (`413` above 1 MB) |
| topic not allowed, certificate URL not SNS's, signature wrong | `403` |
| `SubscriptionConfirmation` | confirmed by fetching its `SubscribeURL`, which must be an SNS URL confirming the same topic (`400` otherwise); `200` `{"status":"confirmed"}`, or `502` when SNS refuses |
| `UnsubscribeConfirmation` | `200` `{"status":"ok"}`; nothing is fetched and nothing resubscribes |
| `Notification` | `200` `{"status":"ok","applied":n,"ignored":m}`, always |

A verified notification always answers 200, because SNS retries anything else. Replays are
harmless: a claim that does not outrank the stored one changes nothing.

**Which id is matched.** SES assigns each message its own id (`mail.messageId`), while Laravel's
`ses` and `ses-v2` mailers, and so this provider and the sign-in library, record the Message-ID
header of the message they submitted. Each event is tried against SES's id first (for a transport
that reports it, such as Symfony's SES API bridge), then against the original Message-ID in
`mail.headers`, then `mail.commonHeaders.messageId`. Event publishing through a configuration set
always includes `mail.headers` (its `commonHeaders.messageId` is SES's id). Identity feedback
notifications include headers only with **Include original headers** turned on; without it only
SES's id arrives, and mail from Laravel's SES mailers matches nothing. Matching is **by message id
only**, never by address. An event for a message this provider has no row for, which is most of an
account-level event destination shared with other applications (including the host's own mail
when embedded), is acknowledged and ignored. Nothing about an ignored event is stored.

Both shapes SES publishes to SNS are read: identity notifications (`notificationType`) and
configuration-set event publishing (`eventType`).

| SES event | State |
|---|---|
| `Delivery` | `delivered` |
| `Bounce`, `bounceType` `Permanent` (including `Suppressed` and `OnAccountSuppressionList`) | `bounced`, hard. The reason is the first bounced recipient's `diagnosticCode`, or the bounce type and subtype. |
| `Bounce`, `Transient` or `Undetermined` | `bounced`, soft |
| `Complaint` | `complained` |
| `Complaint` with `complaintSubType` `OnAccountSuppressionList` | `bounced`, hard: SES never sent it, because an earlier complaint suppressed the address |
| `Complaint` with `complaintFeedbackType` `not-spam` | ignored |
| `Send`, `DeliveryDelay` | ignored: still in flight, and the transport already recorded that SES took it |
| `Reject`, `Rendering Failure`, `Subscription` | ignored |
| `Open`, `Click` | ignored and not stored: this provider does not measure engagement |

### Configuring SES

1. Create an SNS topic for the feedback, in the region SES sends from, used for nothing else.
2. Point SES at it, either:
   - **a configuration set** (preferred): add an event destination of type SNS with that topic,
     choosing the event types Deliveries, Hard bounces and Complaints, and send with that
     configuration set (Laravel's SES mailer: the `ConfigurationSetName` option on the mailer, or
     the `X-SES-CONFIGURATION-SET` header; or make it the sending identity's default configuration
     set). Headers are always included; or
   - **identity notifications**: on the verified domain or address, set the bounce, complaint and
     delivery notification topics, and turn on **Include original headers** for each.

   A configuration set limited to this provider's mail keeps unrelated events, and the throttle,
   off the endpoint. A shared account-level destination works too: its other events are ignored.
3. Set `SES_FEEDBACK_TOPIC_ARNS` to the topic's ARN on the instance (embedded: in the host's
   environment) and rebuild the configuration cache.
4. Subscribe the endpoint to the topic: protocol HTTPS, endpoint
   `https://id.example.test/api/mail-feedback/ses` (embedded:
   `https://app.example.test/auth/api/mail-feedback/ses`), **raw message delivery off**. SNS posts a
   `SubscriptionConfirmation`, which the endpoint confirms itself; the subscription shows as
   confirmed in SNS. If it stays pending (the variable was not set yet, say), request the
   confirmation again from SNS.
5. Send yourself a confirmation link from directory administration and check that the message moves
   to `delivered`.

## What a bounce does

- **Audit.** A move to `bounced` or `complained` writes one provider audit row,
  `outbound_mail_bounced` or `outbound_mail_complained`, with the message's id, kind and bounce type.
  Rows about an invitation carry `invitation_id` and `application` (`auth_method: invitation`); rows
  about an account carry its `user_id` (`auth_method: mail`). No row names an address or the reason.
- **Invitations.** Wherever invitations are listed on an application's
  [access page](application-access-ui.md#invitations), a pending or expired invitation whose latest
  email bounced shows **Bounced**, hard or soft, with the sanitized reason, and one reported as spam
  shows **Reported as spam**. **Send again with a new link** sends a new message, which replaces it.
- **Accounts.** A hard bounce of mail about the account's own address (`email_proof`,
  `password_reset_confirmation`, `impersonation_notice`, `suspicious_sign_in_notice`, `automatic_link_notice`, `passkey_added_notice`, and the sign-in library's kinds, an emailed
  `sign_in_code` above all) flags the account (`users.email_bounced_at`) if it still has the
  address the message went to. The People and groups page shows **Mail bounced** on the person, with the reason. The flag clears when the
  address changes, when the person proves the address (a confirmation link, an emailed sign-in code,
  a completed reset), or when a message sent to the address after every hard bounce is delivered.
  A bounce reported for a message sent before the person last proved the address
  (`users.email_proven_at`) is stale and flags nothing, however late the report arrives.
  Invitation mail never flags an account, and a soft bounce never does.
- **Sign-in codes.** No screen lists them. A hard-bounced code shows only through the account flag
  above: **Mail bounced** in directory administration and an entry in the alert below. A soft bounce,
  a complaint or a delivery of a code is kept in `outbound_mail_messages` (and, for a bounce or
  complaint, the audit row) and shown nowhere else. A person who then signs in with a code has
  proved the address, so a late bounce for that code flags nothing.

### Provider administrators' alert

Active provider administrators see a banner on their home page and in directory administration,
**N emails bounced and need attention**, linking to `/admin/mail-delivery`. No email is sent about
bounces. The page lists:

- accounts flagged as above, each linking to the person in directory administration, where the
  address can be corrected;
- invitations sent from an access page whose latest email bounced (hard or soft) in the last 14
  days, by application, inviter and invitation number, linking to the application's access page.
  The invited address is not shown: provider administration does not include an application's
  invitations, which stay with the people who manage access there.

Nothing is dismissed by hand; each entry clears itself. An account clears as its flag does. An
invitation clears when it is sent again, revoked or accepted, or 14 days after the bounce.
Invitations an application requested for itself, and sign-up links someone asked for, are recorded
but not raised: nobody here sent them or can resend them. The application that requested an
invitation reads its latest message's state and bounce type itself, never the reason, as `delivery`
([application invitations](application-invitations.md#responses)).

## Retention and deletion

Deleting an identity deletes the delivery records of mail about the account. Purging it deletes
those of the invitations purged with it, and any others sent to its address
([identity deletion](identity-deletion.md)). Delivery records are not part of a
[portable directory archive](portable-directory.md), and an import target must have none.

## Enabling, per instance

1. Migrate (`outbound_mail_messages`, `users.email_bounced_at`, `users.email_proven_at`). Recording starts with the release;
   it needs no setting. Recording sign-in codes needs `bherila/auth-laravel` 0.32.10 or later, which
   this package requires, and no migration; an embedded host that pins the package's `require`
   block itself must allow it.
2. On an instance sending through Brevo's API (`MAIL_MAILER=brevo` or `hybrid`; embedded, a host
   mailer using Brevo's API transport), configure Brevo as above. Embedded, set `BREVO_WEBHOOK_TOKEN`
   in the host's environment and rebuild its configuration cache. No schema change and no route
   cache step beyond the host's usual deploy: the route is part of the provider's routes.
3. On an instance whose mail goes through Amazon SES (embedded: a host mailer using Laravel's `ses`
   or `ses-v2` transport, or SES over SMTP), configure SES and SNS as above and set
   `SES_FEEDBACK_TOPIC_ARNS`. Same deploy steps as Brevo's; the instance must be able to reach SNS
   over HTTPS to fetch its signing certificate and confirm the subscription.
