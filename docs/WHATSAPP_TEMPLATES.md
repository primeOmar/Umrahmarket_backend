# WhatsApp templates (Twilio)

WhatsApp only lets a business start a conversation with a **pre-approved template**.
UmrahMarket's templates are all defined in one file, `services/whatsappTemplates.catalog.js`.
They are created in Twilio and sent to WhatsApp for approval from the dashboard (or the setup
script). Each one goes live by itself as soon as WhatsApp approves it.

**A template that is not live is skipped quietly.** Nothing breaks while approval is pending.

Which SID a template is sent with:
1. its Render variable (e.g. `WHATSAPP_TEMPLATE_PASSPORT_FAILED`), when set: this always wins;
2. otherwise the SID saved in the `whatsapp_templates` table by the dashboard or the script, once
   its WhatsApp status is `approved`. The server re-checks templates in review every 5 minutes.

## 1. One-time setup

1. **Database tables.** In Supabase → SQL editor run, in order,
   `sql/2026-12-20_whatsapp_templates.sql` and `sql/2026-12-21_whatsapp_campaigns.sql`.
2. **WhatsApp sender.** You need a WhatsApp Business sender in Twilio (Messaging → Senders) with
   the display name "UmrahMarket". You also need `TWILIO_ACCOUNT_SID`, `TWILIO_AUTH_TOKEN` and
   `TWILIO_WHATSAPP_FROM` (or `TWILIO_WHATSAPP_MESSAGING_SERVICE_SID`) set on Render (already used today).
3. **Images for the card templates.** `CLOUDFLARE_R2_PUBLIC_URL` must be set on Render (it already
   is for package photos). Then, in Message templates, press **Upload sample image** in the yellow
   box. That picture is only what WhatsApp's reviewers see when the templates are submitted.
   - WhatsApp fixes the image **host** (your R2 address) at approval. The picture itself is variable
     `{{1}}`, so every message can use a different one: upload it in the broadcast form.
   - Uploads are converted to JPEG, at most 1600 px wide and under 5 MB. Landscape 1200×628 looks best.
   - Optional Render overrides: `WHATSAPP_MEDIA_BASE_URL` (must equal `CLOUDFLARE_R2_PUBLIC_URL` for
     uploads to work), `WHATSAPP_SAMPLE_IMAGE` (a path under it), `WHATSAPP_SITE_URL` (button links,
     default https://www.umrahmarket.net).

## 2. Create and submit from the dashboard

Superadmin → WhatsApp → **Message templates**:

- **Set up N missing** creates every template that is not set up yet (in the selected audience
  tab) in Twilio and submits it to WhatsApp.
- **Create** on a row does the same for one template.
- **Check approval** asks Twilio for the latest status of every template.
- **Re-create** (rejected templates): change the wording in the catalog and deploy, then press
  it. The old copy is replaced by a new one named `<key>_v2`, `<key>_v3`… because WhatsApp will
  not accept a rejected name again. Approved templates are never replaced.

Re-running is safe: a template already in Twilio under the same name is linked, not duplicated.
UTILITY templates usually take minutes to approve; MARKETING ones can take up to 24 hours.

## 2b. Or from the command line

From `secure-auth-backend`:

```bash
npm run whatsapp:templates                              # dry run: prints every template, sends nothing
npm run whatsapp:templates -- --create --submit         # creates missing ones in Twilio and submits them to WhatsApp
npm run whatsapp:templates -- --status                  # approval status of each one
npm run whatsapp:templates -- --only=passport_failed,promo_new_package --create --submit
npm run whatsapp:templates -- --audience=agent --status
```

The script saves each SID to the database too (it needs the Supabase settings in `.env`), so
there is nothing to paste into Render. It still prints `ENV_VAR=HX…` lines in case you prefer
Render variables.

The templates that existed before keep their old variable names (`TWILIO_TEMPLATE_*_SID`) and the
same `{{1}}, {{2}}…` order. If those are already set on Render, leave them as they are.

## 2c. Sending, images and repeating campaigns

Superadmin → WhatsApp → **Send a message**:

- Pick a template. For an image card, press **Upload image**: the picture is stored in R2 under
  `whatsapp/<month>/` and filled in for you, with a preview.
- Tick **Repeat automatically** to make it a campaign: choose how often (every day to every 30 days),
  the time (Nairobi), an optional end date, and whether to send the first one now.
- **Repeating campaigns** lists them with the next send and the last result. **Edit** loads one
  into the form: change the picture, text or audience and save; the next send uses it. **Pause**,
  **Resume**, **Send now** (restarts the schedule from today) and **Delete** are there too.
- The server checks for due campaigns every 10 minutes. Each send is a normal broadcast, so it
  shows under Recent broadcasts with delivery status. `WHATSAPP_CAMPAIGNS_ENABLED=false` on Render
  stops all campaigns.
- Anyone who replies STOP is skipped by every broadcast and campaign, including numbers that are
  not registered users (`whatsapp_opt_outs`). START removes them from that list.
- More than one promotion a week to the same people can lower the number's quality rating.

## 2d. Template builder (no code)

Superadmin → WhatsApp → **Template builder** makes new templates from a form
(run `sql/2026-12-22_whatsapp_custom_templates.sql` once first):

1. **How is it sent?** *By you* (pick it in Broadcast, once or as a repeating
   campaign) or *Automatically* (choose the event: booking paid, payout sent,
   document rejected, …). Automatic ones are sent with the same values as the
   standard message for that event, either **as well as** it or **instead of** it.
2. **Who receives it**, **type** (Update = UTILITY, Promotion = MARKETING; the
   "Reply STOP" line is added for you) and **layout** (text, text + up to 2
   buttons, or image card; image cards are manual only).
3. Write the message with `{placeholders}`. `{name}` is each person's first
   name; for automatic templates only the event's values can be used. Give an
   example value for each one (WhatsApp's reviewers read them).
4. The preview checks WhatsApp's rules as you type. **Save & submit** creates it
   in Twilio and sends it for approval; it then appears in *Message templates*
   like the built-in ones.

Approved wording can't change: use **Duplicate** and save it under a new name.
**Pause** stops an automatic template without deleting it.

## 2e. Changing the wording of a live template

WhatsApp approves exact wording, so a change needs a new approval. Run
`sql/2026-12-23_whatsapp_template_updates.sql` once, change the text in the catalog
(or builder), deploy, then in *Message templates* press **Check approval**: live
templates whose wording changed show **Live · wording changed**. Press **Update
wording** on one, or **Update wording (N)** for all of them. A new version (`key_vN`)
is submitted while the approved one keeps sending; once WhatsApp approves it the
backend switches over by itself (checked every 5 minutes) and deletes the old copy.
If it is rejected, the old version simply stays live.

A template live through a Render env var keeps using that value until you remove
the env var from Render (after the new version shows as approved).

## 3. Inbound webhook (STOP / START and auto-reply)

In Twilio, open the WhatsApp sender → **"A message comes in"** and set:

```
https://api.umrahmarket.net/api/whatsapp/inbound   (HTTP POST)
```

Set the same URL on Render as `TWILIO_INBOUND_WEBHOOK_URL`. Twilio's signature is checked against
it, and requests with a wrong or missing signature are refused.

| The person sends | What happens |
|---|---|
| STOP, UNSUBSCRIBE, ACHA, SITAKI | `profiles.whatsapp_opt_in = false`. Nothing more is sent to them, including marketing and account updates. |
| START, SUBSCRIBE, ANZA | `whatsapp_opt_in = true` |
| anything else | An auto-reply pointing to the site chat and umrahmarket.net/faq |

## 4. The templates

`{{n}}` follows the order of the variables listed. A ★ marks a template that existed before.

### Clients: account updates (UTILITY)

| Key | Render variable | Variables | Sent when |
|---|---|---|---|
| booking_confirmed ★ | WHATSAPP_TEMPLATE_BOOKING_CONFIRMED | name, package, reference, amount, link | A payment completes (after the receipt email) |
| booking_passport_reminder | WHATSAPP_TEMPLATE_BOOKING_PASSPORT_REMINDER | name, package, missing | Daily 10:30: a paid booking still missing passports (from 2 days after booking, every 3 days, at most 3) |
| passport_failed | WHATSAPP_TEMPLATE_PASSPORT_FAILED | name, traveler, reason | The automatic passport check fails |
| passport_approved | WHATSAPP_TEMPLATE_PASSPORT_APPROVED | name, traveler, package | A superadmin approves the passport |
| passport_rejected | WHATSAPP_TEMPLATE_PASSPORT_REJECTED | name, traveler, reason | A superadmin rejects the passport |
| deposit_plan_received ★ | WHATSAPP_TEMPLATE_DEPOSIT_RECEIVED | name, amount, package, paid_so_far, balance, deadline | A pay-in-bits instalment is received |
| deposit_plan_reminder ★ | WHATSAPP_TEMPLATE_DEPOSIT_REMINDER | name, package, balance, deadline, link | A balance is due soon |
| deposit_plan_completed ★ | WHATSAPP_TEMPLATE_DEPOSIT_COMPLETED | name, package, link | The plan is fully paid |
| savings_deposit_received ★ | WHATSAPP_TEMPLATE_SAVINGS_DEPOSIT | name, amount, receipt, balance, encouragement | A Lipa Mdogo Mdogo deposit is received |
| savings_passport_reminder ★ | WHATSAPP_TEMPLATE_SAVINGS_PASSPORT_REMINDER | name, link | A saver has no passport on file |
| savings_goal_reached ★ | WHATSAPP_TEMPLATE_SAVINGS_GOAL_REACHED | name, balance, link | The savings goal is reached |
| savings_redeemed ★ | WHATSAPP_TEMPLATE_SAVINGS_REDEEMED | name, package, agent, amount, surplus | Savings are used for a booking |
| custom_request_reply ★ | TWILIO_TEMPLATE_CUSTOM_REQUEST_REPLY_SID | reference, summary | A custom package request is answered |

### Clients: marketing image cards (MARKETING, sent from Broadcast)

Every card has an image, a short text, one button that opens umrahmarket.net, and the footer
"Reply STOP to stop offers". `image_path` is the R2 path after the media host, for example
`whatsapp/ramadan-2027.jpg`.

| Key | Render variable | Variables |
|---|---|---|
| promo_new_package | WHATSAPP_TEMPLATE_PROMO_NEW_PACKAGE | image_path, name, package, price, package_path |
| promo_seasonal_offer | WHATSAPP_TEMPLATE_PROMO_SEASONAL_OFFER | image_path, name, offer, offer_path |
| promo_lipa_mdogo | WHATSAPP_TEMPLATE_PROMO_LIPA_MDOGO | image_path, name, weekly_amount |
| promo_finish_booking | WHATSAPP_TEMPLATE_PROMO_FINISH_BOOKING | image_path, name, package, package_path |
| promo_guide_article | WHATSAPP_TEMPLATE_PROMO_GUIDE_ARTICLE | image_path, name, title, article_path |
| umrah_reopened | WHATSAPP_TEMPLATE_UMRAH_REOPENED | image_path, name, reopen_date ("on 15 June" or "today"), offer_path |

### Clients: Umrah season (MARKETING, sent from Broadcast or a campaign)

| Key | Render variable | Variables | When to send |
|---|---|---|---|
| umrah_reopened (card, above) | WHATSAPP_TEMPLATE_UMRAH_REOPENED | image_path, name, reopen_date, offer_path | Before the Hajj pause ends (with the date) and on the day ("today") |
| umrah_closing_soon | WHATSAPP_TEMPLATE_UMRAH_CLOSING_SOON | name, last_date | A few weeks before Umrah visas pause for Hajj |

### Agents

| Key | Category | Render variable | Variables | Sent when |
|---|---|---|---|---|
| agent_welcome ★ | UTILITY | TWILIO_TEMPLATE_WELCOME_SID | name | The agent signs up (asks for documents) |
| agent_documents_reminder ★ | UTILITY | TWILIO_TEMPLATE_REMINDER_SID | name | No documents 48h after signup, then every 48h, at most 5 times (needs ENABLE_VERIFICATION_REMINDERS=true) |
| agent_document_rejected | UTILITY | WHATSAPP_TEMPLATE_AGENT_DOCUMENT_REJECTED | name, document, reason | Automatic: a superadmin rejects a document (the review notes are the reason) |
| agent_documents_fix_reminder | UTILITY | WHATSAPP_TEMPLATE_AGENT_DOCUMENTS_FIX_REMINDER | name, documents | Automatic: rejected documents not replaced; daily 10:00 check, every 3 days, at most 3 times (needs ENABLE_VERIFICATION_REMINDERS=true) |
| agent_verified | UTILITY | WHATSAPP_TEMPLATE_AGENT_VERIFIED | name | Automatic: every required document is approved |
| agent_new_booking | UTILITY | WHATSAPP_TEMPLATE_AGENT_NEW_BOOKING | name, client, package, travelers, amount | A pilgrim pays for their package |
| agent_passport_ready | UTILITY | WHATSAPP_TEMPLATE_AGENT_PASSPORT_READY | name, traveler, package | A passport passes both checks |
| agent_payout_details_approved | UTILITY | WHATSAPP_TEMPLATE_AGENT_PAYOUT_APPROVED | name, method | Bank or M-Pesa details are approved |
| agent_payout_details_rejected | UTILITY | WHATSAPP_TEMPLATE_AGENT_PAYOUT_REJECTED | name, method, reason | The details are rejected |
| agent_package_suspended | UTILITY | WHATSAPP_TEMPLATE_AGENT_PACKAGE_SUSPENDED | name, package, reason | A package is suspended or changes are requested |
| agent_package_restored | UTILITY | WHATSAPP_TEMPLATE_AGENT_PACKAGE_RESTORED | name, package | A suspension is lifted |
| agent_bank_details_request | UTILITY | WHATSAPP_TEMPLATE_AGENT_BANK_DETAILS_REQUEST | name | Daily 10:30: verified agency with no bank account (or a rejected one); every 3 days, at most 3. Also usable from Broadcast |
| agent_payout_sent | UTILITY | WHATSAPP_TEMPLATE_AGENT_PAYOUT_SENT | name, amount, package, client | Superadmin → Accounting → Disburse |
| agent_custom_request | UTILITY | WHATSAPP_TEMPLATE_AGENT_CUSTOM_REQUEST | name, reference, summary, request_path | A pilgrim sends a custom package request: every recipient agent gets the reference, what the pilgrim wants and a "Reply or attach package" button that logs them in and opens that request. Used instead of agent_new_request once live; superadmins can also send it to one agent from Custom Requests. |
| agent_new_request | UTILITY | WHATSAPP_TEMPLATE_AGENT_NEW_REQUEST | name, summary | A pilgrim (or guest) sends a custom package request: every recipient agent |
| agent_offer_accepted | UTILITY | WHATSAPP_TEMPLATE_AGENT_OFFER_ACCEPTED | name, reference | The pilgrim accepts the agent's custom offer |
| agent_deposit_plan ★ | UTILITY | WHATSAPP_TEMPLATE_AGENT_DEPOSIT_PLAN | name, summary, link | A pay-in-bits plan changes |
| agent_package_reminder ★ | MARKETING | TWILIO_TEMPLATE_AGENT_PACKAGE_REMINDER_SID | name | Superadmin → WhatsApp → "Remind agents" |
| agent_feature_update | MARKETING (card) | WHATSAPP_TEMPLATE_AGENT_FEATURE_UPDATE | image_path, name, update | Broadcast |
| agent_umrah_reopened | MARKETING | WHATSAPP_TEMPLATE_AGENT_UMRAH_REOPENED | name, reopen_date | Broadcast / campaign when Umrah reopens; button opens batch upload |
| agent_season_packages | MARKETING | WHATSAPP_TEMPLATE_AGENT_SEASON_PACKAGES | name, season | Broadcast / campaign before a season; button opens batch upload |

### Admins (sent to active superadmins' `phone_number`)

| Key | Render variable | Variables | Sent when |
|---|---|---|---|
| task_assigned ★ | TWILIO_TEMPLATE_TASK_ASSIGNED_SID | name, task | A task is assigned |
| admin_passport_review | WHATSAPP_TEMPLATE_ADMIN_PASSPORT_REVIEW | traveler, package, status | A passport needs a superadmin review (at most once an hour per passport) |
| admin_action_required | WHATSAPP_TEMPLATE_ADMIN_ACTION_REQUIRED | item, details | An agent submits new payout details (reusable for other alerts) |

The daily 10:30 reminders (bank details, passports) are on by default; set `WHATSAPP_REMINDERS_ENABLED=false` on Render to stop them.

## 5. Marketing rules (to protect the number's quality rating)

- **Opt-out is honoured everywhere.** Marketing only goes to people who have not sent STOP, and
  every marketing template says how to stop.
- **Frequency.** At most 1 marketing message a week to clients and 2 a month to agents.
  WhatsApp itself limits how many marketing messages one person receives from all businesses.
- **Relevance beats volume.** Send `promo_finish_booking` to people who started a booking,
  `promo_lipa_mdogo` to visitors who never booked, and `promo_new_package` for packages near the
  person's dates.
- **Timing.** Send between 9am and 7pm East Africa time, and avoid Friday prayer time.
- **Images.** Use clear photos with little text on the image (the text belongs in the message).
  Keep them under 5 MB, and use landscape 1.91:1 or square.
- **Quality rating.** Check Twilio → WhatsApp senders → Quality. If it drops to "Medium", pause
  broadcasts for a week. Repeated blocks lower your daily sending limit.
- **Cost.** Every template message is a paid WhatsApp conversation. MARKETING conversations cost
  more than UTILITY ones, so keep account updates in UTILITY templates and never put offers inside
  them (WhatsApp re-categorises or rejects such templates).

## 6. Adding a template later

1. Add an entry to `services/whatsappTemplates.catalog.js`.
2. Run `npm run test:whatsapp`. It lints the WhatsApp rules: no variable at the start or end,
   no two variables side by side, button titles of 25 characters or fewer, an opt-out on
   marketing, and so on.
3. Deploy, then press **Create** on its row in Superadmin → WhatsApp → Message templates (or run
   the script with `--only=<key> --create --submit`). It goes live once WhatsApp approves it.
4. Send it from code with
   `notifyProfile('<key>', profileId, { name, … })` or `notifyAdmins('<key>', { … })` from
   `services/whatsappNotify.js`. These never throw and skip people who have opted out.
