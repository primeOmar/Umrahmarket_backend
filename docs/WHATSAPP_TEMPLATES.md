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

1. **Database table.** Run `sql/2026-12-20_whatsapp_templates.sql` in Supabase → SQL editor.
2. **WhatsApp sender.** You need a WhatsApp Business sender in Twilio (Messaging → Senders) with
   the display name "UmrahMarket". You also need `TWILIO_ACCOUNT_SID`, `TWILIO_AUTH_TOKEN` and
   `TWILIO_WHATSAPP_FROM` (or `TWILIO_WHATSAPP_MESSAGING_SERVICE_SID`) set on Render (already used today).
3. **Images for the card templates.** Upload a sample image to R2 under `whatsapp/`, for example
   `whatsapp/sample.jpg`.
   - Size: 1200×628 px (landscape) or 1080×1080, JPG or PNG, **under 5 MB**.
   - WhatsApp reviewers reject cards whose sample image does not load.
4. **Image settings** on Render (to create image cards from the dashboard) and in your local
   `.env` (for the script):
   ```
   WHATSAPP_MEDIA_BASE_URL=https://<your public R2 domain>   # falls back to CLOUDFLARE_R2_PUBLIC_URL
   WHATSAPP_SAMPLE_IMAGE=whatsapp/sample.jpg
   WHATSAPP_SITE_URL=https://www.umrahmarket.net             # optional
   ```
   Every card template's image must sit under `WHATSAPP_MEDIA_BASE_URL`. WhatsApp fixes the host
   at approval time, and only the path after it can change per message.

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

### Agents

| Key | Category | Render variable | Variables | Sent when |
|---|---|---|---|---|
| agent_welcome ★ | UTILITY | TWILIO_TEMPLATE_WELCOME_SID | name | The agent is verified |
| agent_documents_reminder ★ | UTILITY | TWILIO_TEMPLATE_REMINDER_SID | name | Documents are missing |
| agent_new_booking | UTILITY | WHATSAPP_TEMPLATE_AGENT_NEW_BOOKING | name, client, package, travelers, amount | A pilgrim pays for their package |
| agent_passport_ready | UTILITY | WHATSAPP_TEMPLATE_AGENT_PASSPORT_READY | name, traveler, package | A passport passes both checks |
| agent_payout_details_approved | UTILITY | WHATSAPP_TEMPLATE_AGENT_PAYOUT_APPROVED | name, method | Bank or M-Pesa details are approved |
| agent_payout_details_rejected | UTILITY | WHATSAPP_TEMPLATE_AGENT_PAYOUT_REJECTED | name, method, reason | The details are rejected |
| agent_package_suspended | UTILITY | WHATSAPP_TEMPLATE_AGENT_PACKAGE_SUSPENDED | name, package, reason | A package is suspended or changes are requested |
| agent_deposit_plan ★ | UTILITY | WHATSAPP_TEMPLATE_AGENT_DEPOSIT_PLAN | name, summary, link | A pay-in-bits plan changes |
| agent_package_reminder ★ | MARKETING | TWILIO_TEMPLATE_AGENT_PACKAGE_REMINDER_SID | name | Superadmin → WhatsApp → "Remind agents" |
| agent_feature_update | MARKETING (card) | WHATSAPP_TEMPLATE_AGENT_FEATURE_UPDATE | image_path, name, update | Broadcast |

### Admins (sent to active superadmins' `phone_number`)

| Key | Render variable | Variables | Sent when |
|---|---|---|---|
| task_assigned ★ | TWILIO_TEMPLATE_TASK_ASSIGNED_SID | name, task | A task is assigned |
| admin_passport_review | WHATSAPP_TEMPLATE_ADMIN_PASSPORT_REVIEW | traveler, package, status | A passport needs a superadmin review (at most once an hour per passport) |
| admin_action_required | WHATSAPP_TEMPLATE_ADMIN_ACTION_REQUIRED | item, details | An agent submits new payout details (reusable for other alerts) |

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
