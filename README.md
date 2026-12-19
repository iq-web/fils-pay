# Fils Pay: a Stripe-style payment platform demo for Iraq

This is a working prototype of a payment company's core system. Merchants sign up, get an API key, and take payments in IQD from cards or mobile wallets. The platform keeps a fee on each payment, holds the money until settlement, and pays merchants out to their bank. A fraud engine checks every payment first.

**All money here is simulated.** No real card network, bank or wallet is connected.

## Live demo

**https://iq-web.github.io/fils-pay/** works on phone or computer.

The live demo has no server. The same platform code (`public/core.js`) runs inside your browser, and data is saved only on that device. This is fine for showing the idea, but a real business needs the server version below. Webhooks to outside URLs usually fail in the browser demo.

## Run it

```powershell
node server.js
```

| Page | URL |
|---|---|
| Merchant dashboard | http://localhost:4242/ |
| Hosted checkout | the link you get when you create a payment |
| Platform admin (your company) | http://localhost:4242/admin (token: `admin_token` in `data.json`) |

All data is saved in `data.json`. Delete that file to start over.

## The business model (same idea as Stripe)

| Revenue line | Demo price | Where to change it |
|---|---|---|
| Card payments | 2.5% + 250 IQD per successful payment | `PRICING.card` in `public/core.js` |
| Mobile wallet payments | 1.5% | `PRICING.wallet` |
| Payouts to merchant bank | 1,000 IQD flat | `PRICING.payout_fee` |
| Refunds | processing fee is kept | `PRICING.refund_fee_returned` |

How the money flows: the customer pays 100,000 IQD. The platform records the charge in the merchant's ledger minus its fee of 2,750 IQD. The net 97,250 stays **pending** for `SETTLEMENT_SECONDS` (60 seconds here, standing in for T+2 days), then becomes **available**. The merchant then requests a payout to their IBAN. The admin page shows gross volume, fee revenue and take rate across all merchants.

## Fraud protection

Each confirmation gets a risk score from 0 to 100 before it reaches the payment network:

| Signal | Score |
|---|---|
| Card or wallet on the blocklist | +100 |
| More than 5 attempts with the same card or wallet in 10 minutes | +80 |
| More than 3 declines with the same card or wallet in 10 minutes | +80 |
| More than 4 different cards or wallets from one customer IP in 10 minutes (card testing). Hosted checkout uses the real IP; server-side confirms should pass `customer_ip`. | +80 |
| Merchant not verified (KYC) and amount over 5,000,000 IQD | +80 |
| Amount of 10,000,000 IQD or more | +40 |
| No cardholder name | +10 |

A score of **75 or more blocks** the payment (`fraud_blocked`). A score of **40 or more flags** it for review on the admin page, where you can block the card or wallet. Single payments over 50,000,000 IQD are always refused. Card numbers are never stored: only the last 4 digits and a one-way fingerprint are kept, and the CVC is never saved. Tune the thresholds in `RISK` in `public/core.js`.

## API (Stripe-like)

Authenticate with `Authorization: Bearer sk_test_...`. On any POST you can send `Idempotency-Key: <uuid>`, so a retried request will not charge twice.

```bash
# create a payment → returns checkout_url to send the customer
curl -X POST localhost:4242/v1/payment_intents -H "Authorization: Bearer $KEY" \
  -H "Content-Type: application/json" -d '{"amount":25000,"description":"Order 1001"}'

# or confirm server-side
curl -X POST localhost:4242/v1/payment_intents/pi_xxx/confirm -H "Authorization: Bearer $KEY" \
  -H "Content-Type: application/json" \
  -d '{"payment_method":{"type":"wallet","phone":"07701234567"}}'
```

| Endpoint | Purpose |
|---|---|
| `POST /api/merchants` | Merchant sign-up (returns the secret key once) |
| `GET /v1/account` | Account and pricing |
| `POST/GET /v1/payment_intents` | Create or list payments (`capture_method: "manual"` to authorize first) |
| `POST /v1/payment_intents/:id/confirm` · `/capture` · `/cancel` | Payment lifecycle |
| `POST/GET /v1/refunds` | Full or partial refunds |
| `GET /v1/balance` · `/v1/balance_transactions` | Ledger |
| `POST/GET /v1/payouts` | Pay out to the merchant's bank |
| `POST/GET /v1/webhook_endpoints` · `GET /v1/events` | Webhooks, signed with `FilsPay-Signature: t=…,v1=HMAC_SHA256(secret, "t.body")` and retried with backoff |

**Test cards:** `4242 4242 4242 4242` succeeds, `4000 0000 0000 0002` is declined, `4000 0000 0000 9995` has insufficient funds, and `4000 0000 0000 3220` needs OTP `123456`. **Test wallets:** any `07XXXXXXXXX` number works, and a number ending in `0000` is declined.

## What a real launch in Iraq needs (outside the code)

This prototype covers the software side. To run it as a business you would also need the following. Confirm the details with a local lawyer and the regulator.

1. **License.** Electronic payment services in Iraq are regulated by the Central Bank of Iraq (CBI). You need a payment service provider or payment gateway license before you handle real money.
2. **A sponsor or settlement bank.** Merchant funds are held and paid out through a licensed Iraqi bank.
3. **Connections to the real networks.** That means the national switch and card acquiring (for local cards, Visa and Mastercard through an acquirer), plus agreements and APIs with the mobile wallet providers. In this code they would replace `authorize()` in `public/core.js`.
4. **KYC and AML.** Verify merchants (commercial registration, owner ID, bank account), screen against sanctions lists, monitor transactions, and report suspicious activity.
5. **Security.** You need PCI DSS compliance for card data, card numbers tokenized in a vault instead of passing through your app servers, HTTPS everywhere, a real database (PostgreSQL) instead of `data.json`, and audit logs.
6. **Disputes and chargebacks.** You need a process for customers who dispute payments, and a reserve held back from risky merchants.
