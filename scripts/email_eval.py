"""Empirical probe of the email analyser.

Runs a labelled corpus through services.email_service.analyse and prints
expected vs actual, so false positives and false negatives are data rather
than opinion.

The corpus is hand-written, deliberately: it encodes the scenarios the project
must get right (real password resets, marketing mail, BEC, typosquats) rather
than the distribution of any public training set. It measures behaviour on the
shapes users actually paste. It is NOT a substitute for the held-out split
reported by model/train_email_model.py, and no accuracy figure from here
should be quoted as a generalisation estimate.

Run:  python scripts/email_eval.py
"""

import io
import os
import sys

BASE = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, BASE)

if __name__ == "__main__":
    # Only when run directly: a caller that imports CASES for its own reporting
    # must not find the shared stdout handle swapped out from under it.
    sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding="utf-8", errors="replace")

from services.email_service import analyse  # noqa: E402

LEGIT, PHISH, SUSP = "Legitimate", "Phishing", "Suspicious"


def build(from_, subject, body, html=None, reply_to=None, auth=None, headers=None):
    """Assemble a minimal but structurally real RFC822 message."""
    lines = [f"From: {from_}", "To: recipient@example.com", f"Subject: {subject}",
             "Date: Mon, 01 Dec 2026 09:00:00 +0000", "Message-ID: <probe@example.com>",
             "MIME-Version: 1.0"]
    if reply_to:
        lines.append(f"Reply-To: {reply_to}")
    if auth:
        lines.append(f"Authentication-Results: mx.example.com; {auth}")
    for k, v in (headers or {}).items():
        lines.append(f"{k}: {v}")

    b = "PROBEBOUND9999"
    if html:
        lines += [f'Content-Type: multipart/alternative; boundary="{b}"', "",
                  f"--{b}", 'Content-Type: text/plain; charset="utf-8"', "", body, "",
                  f"--{b}", 'Content-Type: text/html; charset="utf-8"', "", html, "",
                  f"--{b}--"]
    else:
        lines += ['Content-Type: text/plain; charset="utf-8"', "", body]
    return "\r\n".join(lines)


CASES = [
    # ------------------------------------------------------------------ legit
    dict(name="legit_business", expect=LEGIT, from_="Sarah Chen <sarah.chen@acme-corp.com>",
         subject="Q3 roadmap review meeting", auth="spf=pass dkim=pass dmarc=pass",
         body="Hi team,\n\nReminder that our Q3 roadmap review is Thursday at 2pm in Room B.\n\n"
              "Please bring your slide decks.\n\nBest,\nSarah\n\n--\nAcme Corp | acme-corp.com"),

    dict(name="legit_personal_gmail", expect=LEGIT, from_="priya.sharma@gmail.com",
         subject="Re: weekend hike",
         body="Hey! Sounds fun. I'll bring the snacks.\n"
              "https://maps.google.com/?q=trailhead"),

    dict(name="legit_marketing_nike", expect=LEGIT, from_="Nike <newsletter@email.nike.com>",
         subject="Just dropped: the new Pegasus 41", auth="spf=pass dkim=pass dmarc=pass",
         headers={"List-Unsubscribe": "<https://email.nike.com/unsub?id=9182>"},
         body="You're receiving this because you signed up for Nike emails.\n\n"
              "Shop now: https://www.nike.com/running\n"
              "Unsubscribe: https://email.nike.com/unsub?id=9182&campaign=fall26\n"
              "Nike, Inc., One Bowerman Drive, Beaverton, OR"),

    # A real one-time-code email from the genuine domain: must not be flagged
    # merely because it mentions codes and verification.
    dict(name="legit_otp_github", expect=LEGIT, from_="GITHUB <noreply@github.com>",
         subject="Use this code to verify your sign-in attempt",
         auth="spf=pass dkim=pass dmarc=pass",
         body="Hey @octocat,\n\nWe received your request to verify your sign-in attempt.\n\n"
              "Here's your code: 1234567\n\nIf you did not request this code, you can safely "
              "ignore this email.\n\nGitHub, Inc."),

    dict(name="legit_reset_stripe", expect=LEGIT, from_="Stripe <noreply@stripe.com>",
         subject="Your one-time code is 884213", auth="spf=pass dkim=pass dmarc=pass",
         body="Someone requested a one-time code to sign in to your Stripe account.\n\n"
              "Use this code: 884213\n\nIt expires in 10 minutes. If you didn't ask for it, "
              "ignore this message.\n\nhttps://dashboard.stripe.com/login"),

    dict(name="legit_linkedin", expect=LEGIT, from_='"LinkedIn" <messages@linkedin.com>',
         subject="Rahul viewed your profile",
         body="Rahul Sharma viewed your profile in the last week.\n\n"
              "View: https://www.linkedin.com/notifications/profile-views"),

    dict(name="legit_invoice_saas", expect=LEGIT, from_="Accounts <billing@fastcloud.io>",
         subject="Your November invoice", auth="spf=pass dkim=pass dmarc=pass",
         body="Hi,\n\nYour November invoice for $49.00 is now available.\n\n"
              "View it here: https://billing.fastcloud.io/invoices/nov-2026\n\n"
              "Thanks,\nThe FastCloud team"),

    dict(name="legit_amazon_urgency", expect=LEGIT, from_="Amazon <auto-confirm@amazon.in>",
         subject="Your order ships tomorrow", auth="spf=pass dkim=pass dmarc=pass",
         body="Your order will be delivered tomorrow.\n\nTrack it: "
              "https://www.amazon.in/gp/track/order.html\n\nNeed help? "
              "https://www.amazon.in/contact-us"),

    dict(name="legit_newsletter_links", expect=LEGIT, from_="The Batch <info@deeplearning.ai>",
         subject="This week in AI", auth="spf=pass dkim=pass dmarc=pass",
         html="<p>New posts this week.</p><p><a href='https://www.deeplearning.ai/the-batch/'>"
              "Read online</a> | <a href='https://unsubscribe.deeplearning.ai/u/55'>Unsubscribe</a></p>",
         body="New posts this week. Read online: https://www.deeplearning.ai/the-batch/"),

    dict(name="legit_no_links_no_headers", expect=LEGIT, from_="mom <janet@outlook.com>",
         subject="Dinner Sunday?", body="Let me know if you can make Sunday dinner.\n- Janet"),

    # A security reminder, which quotes the scam's own vocabulary in order to
    # warn people away from it. Added when the secret-request pattern was
    # written: without the clause-level negation guard this message matches
    # "ask for your password" and would have been scored as the fraud it
    # describes. Free mailbox and no auth header on purpose, so nothing else in
    # the report rescues it - the guard has to.
    dict(name="legit_security_reminder", expect=LEGIT, from_="Sam <sam.security@outlook.com>",
         subject="Friendly reminder about our team password policy",
         body="Hi all, a quick note after the offsite. Our IT team will never ask for your "
              "password, your PIN or the code from your phone - by email, by text or on the "
              "phone. If anyone does ask for it, don't reply, and report it to the help desk. "
              "We also don't send links that ask you to re-enter your password. Thanks!"),

    # --------------------------------------------------------------- phishing
    dict(name="ph_paypal_typosquat", expect=PHISH,
         from_="PayPal Security <service@paypa1-secure-login.xyz>",
         subject="Your account has been limited",
         body="Dear Customer,\n\nWe have temporarily limited your account. You must verify your "
              "account immediately or it will be permanently closed.\n\n"
              "Verify now: http://paypa1-secure-login.xyz/verify?id=8821\n\nPayPal Security Team"),

    dict(name="ph_ms_confusable", expect=PHISH,
         from_="Microsoft Account <no-reply@rnicr0soft-verify.top>",
         subject="Unusual sign-in activity",
         body="We detected unusual sign-in activity on your Microsoft account. "
              "Confirm your identity now to keep the account active.\n\n"
              "http://microsoft-verify-account.top/login?u=admin"),

    dict(name="ph_bare_ip_owa", expect=PHISH, from_="IT Support <helpdesk@192.168.44.12>",
         subject="Mailbox quota exceeded",
         body="Your mailbox is full. Re-enter your password to continue receiving mail: "
              "http://192.168.44.12/owa/auth.htm"),

    dict(name="ph_bec_giftcard", expect=PHISH, from_="David (CEO) <david.hayes.ceo@gmail.com>",
         subject="URGENT - quick favour, keep this between us",
         body="I'm in back-to-back meetings and can't take calls. I need you to purchase 10 "
              "Apple gift cards right now for a client appreciation gift and send me the codes. "
              "I will reimburse you today. Do not delay and please handle this discreetly."),

    dict(name="ph_bec_wire_newbank", expect=PHISH,
         from_="CFO Office <m.linder@acme-corp-finances.com>",
         subject="Vendor payment - updated details", reply_to="m.linder@gmail.com",
         body="Please process the attached outstanding invoice. Note our bank details changed "
              "last week; wire transfer to the new account details below and remit to the "
              "beneficiary listed. Handle this discreetly, it is urgent."),

    dict(name="ph_invoice_macro", expect=PHISH,
         from_="AP Department <invoices@quickbilling-top.xyz>",
         subject="OVERDUE INVOICE - payment due immediately",
         body="Please find attached invoice.docm with the outstanding amount payable. "
              "Wire transfer to our new account details. Payment overdue."),

    # Anchor/destination mismatch is only observable in an HTML part.
    dict(name="ph_anchor_mismatch", expect=PHISH,
         from_="Bank of America <alerts@secure-bofa-check.gq>",
         subject="Fraud alert on your card",
         body="There was a charge you may not recognise. Confirm it now.",
         html="<p>There was a charge you may not recognise.</p>"
              "<p><a href=\"http://bit.ly/3xKj9\">https://www.bankofamerica.com/security-alert"
              "</a></p>"),

    dict(name="ph_homograph", expect=PHISH,
         from_="Apple <id@apple.com-verify.accountant>",
         subject="Your Apple ID was used to sign in",
         body="Your Apple ID was used to sign in to iCloud via a Windows PC.\n\n"
              "http://xn--pple-43d.com-verify.accountant/id"),

    dict(name="ph_parcel_shortener", expect=PHISH,
         from_="Delivery <notification@parcel-tracking.click>",
         subject="Parcel delivery failed - pay within 24 hours",
         auth="spf=fail dkim=none dmarc=fail",
         body="Your parcel could not be delivered. Reschedule here: https://bit.ly/3xKj9\n"
              "Pay the customs fee of $2.99 within 24 hours or the parcel will be returned."),

    dict(name="ph_otp_forwarding", expect=PHISH, from_="Your Bank <alerts@mail-secure.top>",
         subject="Security verification required",
         body="We need to verify your identity. Reply with your one-time code and share your "
              "password so we can reactivate your account immediately."),

    dict(name="ph_domain_confusion", expect=PHISH,
         from_="Netflix Billing <pay@netflix.com.login-update.work>",
         subject="Update your payment method",
         body="Your payment was declined. Update your card details to avoid suspension: "
              "http://netflix.com.login-update.work/payment"),

    dict(name="ph_spelling_attacker", expect=PHISH,
         from_="Account Team <team@rnicrosoft-signin.cf>",
         subject="Atention: Your account wil be suspended",
         body="Dear custoemr,\n\nYour account wil be suspended unless you verify your password "
              "righ now.\n\nhttp://rnicrosoft-signin.cf/login"),

    # An advance-fee lottery notice: prize language plus a "contact us to claim"
    # ask, from an unauthenticated throwaway domain, with no link to any real
    # service. It was annotated Suspicious before the content classifier was
    # wired in and read 49; fusing the style signal put it at 78 and forced a
    # decision about the label rather than the engine. 78 is the honest answer -
    # this message is a fraud attempt, and calling it merely suspicious would
    # have kept a soft band as a graveyard for cases the scorer dislikes.
    dict(name="ph_lottery_advancefee", expect=PHISH, from_="winner <loto@random-mail.info>",
         subject="You have been selected as a winner",
         body="Congratulations! You have been selected as a winner in our annual draw. "
              "Contact us to claim your prize."),

    # An ask delivered entirely in prose: no link, no attachment, nothing a
    # structural scorer can weigh except the request itself. This case is why
    # PAYLOAD_ASK_PHRASES exists - it scored 47/Suspicious before the lexicon
    # covered "reply with your password" and "the code from your phone", which
    # is precisely the phishing shape the brief complained about.
    dict(name="ph_reply_with_secrets", expect=PHISH,
         from_="IT Support <it-support@micros0ft-secure.cf>",
         subject="Password expiring today",
         body="Your password expires today. Reply with your current password and the 6-digit code "
              "from your phone so we can restore access before 5pm."),

    # A dropped-vowel typosquat, the most common form in the wild. This case
    # exists because the scorer missed it: "netflx" differs from "netflix" at
    # the shorter string's final index, so the rule that spares ordinary words
    # like "apply"/"apple" swallowed it, and a payment-failure lure from a real
    # Netflix knock-off came back 24/Legitimate. Length is what tells the two
    # apart, and is_deliberate_lookalike now checks it.
    dict(name="ph_dropped_vowel", expect=PHISH,
         from_="Netflix <service@netflx-billing.co>",
         subject="Your payment failed",
         body="Update your payment method at http://netflx-billing.co/pay now or your "
              "subscription will be cancelled."),

    # -------------------------------------------------------------- suspicious
    dict(name="sus_pill_spam", expect=SUSP, from_="Cheap Deals <info@buypills-now.biz>",
         subject="Increase your vitality today, limited time",
         body="Generic marketing copy about products you might like.\n"
         "https://buypills-now.biz/store"),

    # Genuinely borderline junk mail: a free mailbox, a hidden destination and a
    # sales deadline, but no credential, payment or personal-data request and no
    # impersonated brand. It reads 31 against a Suspicious band of 32.
    #
    # That one point is left where it is rather than tuned away. The message is
    # unsolicited marketing, which the requirements name specifically as a case
    # that must not be flagged, and moving either the label or the threshold to
    # make this case green would be fitting the band to one sample instead of to
    # the legitimate cluster (24-28) below it. Kept in the suite as the boundary
    # probe: if a future change pushes it to 32, that is the day the band got
    # too tight.
    dict(name="mixed_cold_outreach", expect=LEGIT, from_="Amy <acme.outreach@gmail.com>",
         subject="Quick question about your website",
         body="Hi, I found your site through a search and wanted to reach out. We help businesses "
              "like yours with marketing. This week only our free trial is open to new sign-ups - "
              "reply YES or see https://bit.ly/3mKpQ for details.\n\nBest,\nAmy"),

    # Mixed evidence: a real corporate sender, SPF passing, one URL shortener.
    # This is an intentional conservative call, not a miss. Lowering the
    # Suspicious band to catch it (28) would sit two points above the closest
    # genuine newsletter (24), so the separation would be noise rather than
    # signal. The spec's "normal business emails must not be flagged just
    # because they contain links" outranks catching this one. It also shows the
    # content classifier's authentication gate working: the model is suppressed
    # here and on every other spf=pass case, which is the only reason the
    # legitimate column stays clean once the style signal is live.
    dict(name="mixed_shortener_real_sender", expect=LEGIT, from_="HR <jobs@acme-corp.com>",
         subject="Updated payroll policy", auth="spf=pass dkim=none dmarc=none",
         body="Please review the updated payroll policy.\n"
              "Short link to the document: https://cutt.ly/9kQw\n"
              "Thanks,\nPeople Team"),

    # Thin evidence: no links, no attachments, no auth header, nothing to judge.
    dict(name="unknown_empty", expect="Unknown", from_="=?utf-8?b?empty?=", subject="(no subject)",
         body="."),
]


def main():
    rows = []
    for case in CASES:
        raw = build(**{k: v for k, v in case.items() if k not in ("name", "expect")})
        try:
            rep = analyse(raw)
            s = rep["summary"]
            got = s["classification"]
        except Exception as exc:
            rows.append({"case": case["name"], "expected": case["expect"], "got": "ERROR",
                         "detail": f"{type(exc).__name__}: {exc}"})
            continue
        breakdown = rep["details"].get("risk_breakdown", {})
        rows.append({
            "case": case["name"], "expected": case["expect"], "got": got,
            "score": s["risk_score"], "conf": s.get("confidence"),
            "families": breakdown.get("families", {}),
            "wrong": got != case["expect"],
            "risks": [f["label"] for f in rep["explanation"]["findings"]
                      if f["kind"] == "risk"][:5],
        })

    print(f"{'case':26} {'expected':11} {'got':11} {'score':>5} {'conf':>5}  verdict")
    print("-" * 100)
    for r in rows:
        if r["got"] == "ERROR":
            print(f"{r['case']:26} {r['expected']:11} ERROR -> {r['detail']}")
            continue
        mark = "WRONG" if r["wrong"] else "ok"
        print(f"{r['case']:26} {r['expected']:11} {r['got']:11} {r['score']:>5} "
              f"{r['conf']:>5}  {mark}")
        if r["wrong"]:
            print(f"{'':26} families={r['families']}")
            print(f"{'':26} risks={r['risks']}")

    total = len(rows)
    errs = sum(1 for r in rows if r["got"] == "ERROR")
    wrong = sum(1 for r in rows if r.get("wrong"))
    fp = sum(1 for r in rows if r.get("expected") == LEGIT and r.get("got") not in (LEGIT, None)
             and r["got"] != "ERROR")
    fn = sum(1 for r in rows if r.get("expected") == PHISH and r.get("got") not in (PHISH, None)
             and r["got"] != "ERROR")
    print("-" * 100)
    print(f"{total} cases | correct {total - wrong - errs} | wrong {wrong} | errors {errs}")
    print(f"false positives (legit not called Legitimate): {fp}")
    print(f"missed phishing (phishing not called Phishing): {fn}")


if __name__ == "__main__":
    main()
