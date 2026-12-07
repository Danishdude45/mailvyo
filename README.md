# Mailvyo

Send the newsletter. Automate the follow-up.

[![Inside Mailvyo: watch the product tour](docs/inside-mailvyo.jpg)](https://mailvyo.com/tour.mp4)

**[Watch the 80-second product tour](https://mailvyo.com/tour.mp4)** or try it at [mailvyo.com](https://mailvyo.com).

[![Deploy to Cloudflare](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/Danishdude45/mailvyo)

One click puts your own copy on your Cloudflare account: the Worker, its database and the every-minute cron. Free under the MIT license. Or use the hosted version at [mailvyo.com](https://mailvyo.com) for $9 a month per store.

Mailvyo sends email campaigns and runs Shopify automations (welcome, abandoned checkout, post-purchase and winback) through **your own [Resend](https://resend.com) account**. It runs on Cloudflare Workers and D1.

- **Hosted:** [mailvyo.com](https://mailvyo.com), $9 a month per store (up to 10,000 contacts, then $29). 14 days free.
- **Self-hosted:** free under the MIT license. Deploy it to your own Cloudflare account with the button above.

## What it does

- **Workspaces:** one account runs several stores or brands, each with its own audience, sender, lists and stats. Switch between them at the top of the sidebar.
- **Campaigns** to everyone who said yes to email, to one list, or only engaged people. Paste your own HTML or write in the editor, preview on desktop and phone, run the spam check, send a test, send now or schedule. Sent in batches of 100.
- **Automations** from your Shopify store: welcome (new subscriber), abandoned checkout, post-purchase and winback (90 days quiet). Each is a series of emails with waits you set. All start switched off.
- **Audience and lists:** Shopify customers sync by themselves; import a CSV of people who said yes, into a named list if you like.
- **Engagement:** the people who really read or clicked, hottest first, with one button to write them a personal follow-up from your own mail app. A click webhook can hand real clickers to your CRM.
- **Delivery:** live checks of your domain (DKIM, SPF, DMARC, link domain) and where your email lands by mailbox provider, with what to change if one is filing you as junk.
- **Analytics:** revenue from Shopify orders matched to real clicks or opens (or a Mailvyo link), campaign and automation results, and reader rate by provider.
- **Connect Claude:** a built-in MCP connector at `/mcp` (OAuth). Claude can read results, write and edit campaigns and automation emails, run the spam check and send you tests. It only sends to customers after you say so, and never sees your Resend key or Shopify token.
- **Guard rails before every send:** consent for marketing flows, an order ends abandoned-checkout and winback emails, no more than one automation email per person in 16 hours, a warm-up limit that starts at 50 a day and doubles every 3 days.
- **Brakes:** a campaign stops itself if more than 8% bounce, and a store's sending pauses if bounces pass 5% or spam complaints pass 0.2% over 7 days.
- **Honest numbers:** opens and clicks from email security scanners, Apple Mail preloading and link checkers are filtered out.
- **Clean list:** hard bounces, spam complaints and unsubscribes come off by themselves (Resend webhooks, signed and checked). One-click unsubscribe headers on every email.

## Deploy in one click

1. Click **Deploy to Cloudflare** above and sign in to Cloudflare (the free plan works for small stores).
2. Cloudflare copies this repo to your GitHub, creates the `mailvyo` database and deploys the Worker. On the setup page:
   - **OWNER_EMAIL:** your email address. Only this email can create the owner account.
   - **ENC_KEY:** any long random password (32+ characters). Save a copy. Leave it empty and Mailvyo makes one for you.
3. Open your new Worker's address (it ends in `workers.dev`), sign up with your owner email, and follow the setup steps in the app.

Every push to your copy of the repo redeploys it, so you can pull in updates from this repo when you like.

### Then, in the app

1. **Resend:** create an API key with *Full access* and paste it in Settings. Mailvyo adds your sending domain and its webhook to your Resend account.
2. **Sender:** set your From address and postal address. Add the DNS records Resend shows for your domain.
3. **Shopify (optional):** in Shopify admin, *Settings → Apps → Develop apps → Build apps in Dev Dashboard*. Create an app with the `read_customers` and `read_orders` scopes, release it, install it on your store, then paste its Client ID and secret into Mailvyo.

Mailvyo keeps the first public address it is opened on and uses it for tracking, unsubscribe and webhook links. If you later move it to your own domain (best: `https://mail.yourstore.com`), set `PUBLIC_BASE` to that address.

## Deploy from the command line

You need Node 20+ and a Cloudflare account.

```sh
git clone https://github.com/Danishdude45/mailvyo && cd mailvyo
npm install
npx wrangler deploy        # creates the D1 database on the first deploy
```

Optional: set your own key with `openssl rand -base64 32 | npx wrangler secret put ENC_KEY`, and set `OWNER_EMAIL` in `wrangler.toml` before the first deploy.

### Settings (wrangler vars and secrets)

| Name | What it does |
| --- | --- |
| `ENC_KEY` (secret) | Encrypts stored keys and signs tracking links. 32 random bytes in base64, or any long password. Empty: Mailvyo makes one and keeps it in your database. Changing it later breaks old links and stored keys. |
| `OWNER_EMAIL` | Only this email can create the first (owner) account. Empty: the first sign-up is the owner. |
| `PUBLIC_BASE` | The public address of your Mailvyo. Empty: the first address it is opened on. |
| `SELF_HOSTED` | `1` turns billing off. |
| `ALLOW_SIGNUP` | `1` lets more people create accounts on a self-hosted copy. |
| `SYSTEM_RESEND_KEY`, `SYSTEM_FROM` (optional) | Lets Mailvyo send its own password-reset emails. |

## The code

`src/worker.js` is the whole app in one file, exactly as it runs on mailvyo.com: the API, the cron, the app pages and the MCP connector. Sections are marked with `// src/<part>.js` comments (util, db, workspace, auth, mail, flows, shopify, contacts, campaigns, engage, delivery, track, billing, pages, index, setup, pay, analytics, mcp). Billing and the `pay` section only run on the hosted version; `SELF_HOSTED=1` switches them off. `schema.sql` is the database it creates on start-up, and `pages/homepage.html` is the mailvyo.com front page.

## Development

```sh
npm install
npm test            # end-to-end tests in Miniflare (Resend, Shopify and Stripe are mocked)
npm run preview     # local preview with sample data at http://localhost:8799 (demo@shop.test / demopassword1)
```

## License

MIT. See [LICENSE](LICENSE).
