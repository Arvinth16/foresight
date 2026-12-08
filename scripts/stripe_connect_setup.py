"""Set up Stripe Connect test-mode payouts for the local cluster (run once, after turning on Connect in the
Stripe Dashboard: Connect -> Get started). Creates a Custom connected account for the supplier "acme" with
Stripe's test identity values and test bank account (sort code 108800), tops up the platform balance with
Stripe's instant-available test card, and writes config/local/stripe_connect.json, which maps the trusted
account Foresight anchors (GB12ACME) to that connected account. Test mode only; the key is never printed.
usage: python3 scripts/stripe_connect_setup.py [top-up pence, default 500000]"""
import base64, json, pathlib, sys, time, urllib.error, urllib.parse, urllib.request
root = pathlib.Path(__file__).resolve().parent.parent
key = (root / "config/local/stripe_test_key").read_text().strip()
if not key.startswith(("sk_test_", "rk_test_")): sys.exit("only a Stripe test-mode key is accepted")
auth = "Basic " + base64.b64encode((key + ":").encode()).decode()
def call(path, form=None):
    req = urllib.request.Request("https://api.stripe.com/v1/" + path, data=urllib.parse.urlencode(form).encode() if form else None, headers={"Authorization": auth})
    try: return json.load(urllib.request.urlopen(req, timeout=60))
    except urllib.error.HTTPError as e: sys.exit(f"{path}: {json.load(e).get('error', {}).get('message')}")
out = root / "config/local/stripe_connect.json"
have = json.loads(out.read_text()) if out.exists() else {}
if "GB12ACME" not in have:
    acct = call("accounts", {"type": "custom", "country": "GB", "business_type": "company", "capabilities[transfers][requested]": "true",
        "company[name]": "Acme Supplies Ltd", "company[address][line1]": "address_full_match", "company[address][city]": "London",
        "company[address][postal_code]": "W1 1AA", "company[address][country]": "GB", "company[phone]": "+447700900000",
        "company[registration_number]": "00000000", "company[directors_provided]": "true", "company[executives_provided]": "true", "company[owners_provided]": "true",
        "business_profile[mcc]": "5045", "business_profile[url]": "https://accessible.stripe.com", "business_profile[product_description]": "Office supplies",
        "tos_acceptance[date]": str(int(time.time())), "tos_acceptance[ip]": "8.8.8.8",
        "external_account[object]": "bank_account", "external_account[country]": "GB", "external_account[currency]": "gbp",
        "external_account[routing_number]": "108800", "external_account[account_number]": "00012345", "metadata[foresight_payee]": "acme"})
    have["GB12ACME"] = acct["id"]
    out.write_text(json.dumps(have)); out.chmod(0o600)
    print("connected account for acme:", acct["id"], "transfers capability:", acct.get("capabilities", {}).get("transfers"),
          "still due:", acct.get("requirements", {}).get("currently_due"))
amount = int(sys.argv[1]) if len(sys.argv) > 1 else 500000
pi = call("payment_intents", {"amount": str(amount), "currency": "gbp", "payment_method": "pm_card_bypassPending", "confirm": "true",
    "automatic_payment_methods[enabled]": "true", "automatic_payment_methods[allow_redirects]": "never", "description": "Foresight test top-up"})
print("topped up", amount, "pence:", pi["status"])
