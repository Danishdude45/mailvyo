# Mailvyo

Send the newsletter. Automate the follow-up.

Mailvyo sends email campaigns and runs Shopify automations (welcome, abandoned checkout, post-purchase and winback) through **your own [Resend](https://resend.com) account**. It runs on Cloudflare Workers and D1, with a cron every minute.

- **Hosted:** [mailvyo.com](https://mailvyo.com), $9 a month per store (up to 10,000 contacts, then $29).
- **Self-hosted:** free under the MIT license. Deploy it to your own Cloudflare account.

## What it does

- **Campaigns** to everyone who said yes to email, or only engaged people. Paste your own HTML or write in the editor, preview on desktop and phone, send a test, send now or schedule. Sent in batches of 100.
- **Automations** from your Shopify store: welcome (new subscriber), abandoned checkout, post-purchase and winback (90 days quiet). Each is a series of emails with waits you set. All start switched off.
- **Guard rails before every send:** consent for marketing flows, an order ends abandoned-checkout and winback emails, no more than one automation email per person in 16 hours, a warm-up limit that starts at 50 a day and doubles every 3 days.
- **Brakes:** a campaign stops itself if more than 8% bounce, and a store's sending pauses if bounces pass 5% or spam complaints pass 0.2% over 7 days.
- **Honest numbers:** opens and clicks from email security scanners are filtered out. Revenue is credited to the email a buyer clicked (or opened) in the 5 days before ordering.
- **Clean list:** hard bounces, spam complaints and unsubscribes come off by themselves (Resend webhooks, signed and checked). One-click unsubscribe headers on every email.

## Self-host in 10 minutes

You need a Cloudflare account (the free plan works for small stores) and Node 20+.

```sh
git clone https://github.com/Danishdude45/mailvyo && cd mailvyo
npm install
npx wrangler d1 create mailvyo           # copy the database_id into wrangler.toml
openssl rand -base64 32 | npx wrangler secret put ENC_KEY
npm run build && npx wrangler deploy
```

Then open your Worker's address, create your account (the first account is the owner; sign-up closes after that), and follow the setup steps in the app:

1. **Resend:** create an API key with *Full access* and paste it in Settings. Mailvyo adds your sending domain and its webhook to your Resend account.
2. **Sender:** set your From address and postal address. Add the DNS records Resend shows for your domain.
3. **Shopify:** in Shopify admin, *Settings → Apps → Develop apps → Build apps in Dev Dashboard*. Create an app with the `read_customers` and `read_orders` scopes, release it, install it on your store, then paste its Client ID and secret into Mailvyo.

Set `PUBLIC_BASE` in `wrangler.toml` to the address your Worker answers on (a custom domain such as `https://mail.yourstore.com` is best), because tracking and unsubscribe links use it.

### Settings (wrangler vars and secrets)

| Name | What it does |
| --- | --- |
| `ENC_KEY` (secret) | 32 random bytes, base64. Encrypts stored keys and signs tracking links. Keep it safe; changing it breaks old links and stored keys. |
| `PUBLIC_BASE` | The public address of your Mailvyo. |
| `SELF_HOSTED` | `1` turns billing off. |
| `ALLOW_SIGNUP` | `1` lets more people create accounts on a self-hosted copy. |
| `SYSTEM_RESEND_KEY`, `SYSTEM_FROM` (optional) | Lets Mailvyo send its own password-reset emails. |

## Development

```sh
npm test            # builds, then runs the end-to-end tests in Miniflare (Resend, Shopify and Stripe are mocked)
node test/serve.mjs # local preview with sample data at http://localhost:8799 (demo@shop.test / demopassword1)
```

## License

MIT. See [LICENSE](LICENSE).
