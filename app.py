# ===================================================== #
#      PHISHGUARD: PHISHING URL DETECTOR (STREAMLIT)    #
#                 BICS 2303 Group 4                     #
# ===================================================== #
# Run with:  streamlit run app.py
# Needs these files in the same folder (all produced by the Colab notebook):
#   phishing_model.pkl, feature_names.pkl, url_features.py

# GUI
import streamlit as st
# Data tabling
import pandas as pd
# Load the saved model
import joblib
# The SAME feature extractor that was used for training
from url_features import extract_features


# Load model and feature list once, then cache them so the app stays fast
@st.cache_resource
def load_model():
    model = joblib.load("phishing_model.pkl")
    feature_names = joblib.load("feature_names.pkl")
    return model, feature_names


model, FEATURE_NAMES = load_model()

st.set_page_config(page_title="PhishGuard: Phishing URL Detector", page_icon="🛡️", layout="centered")

st.title("🛡️ PhishGuard: Phishing URL Detector")
st.write("Paste a link you received by SMS, WhatsApp or email. PhishGuard checks the **text of the URL only** "
         "(it never opens the website) and estimates how likely it is to be a phishing link.")
st.info("Disclaimer: this is a machine learning prototype for academic purposes (BICS 2303). "
        "A 'legitimate' verdict is not a guarantee that a link is safe. Always verify with the official source.")

# ========================== #
#         INPUT FORM         #
# ========================== #
examples = {
    "(type your own)": "",
    "University homepage": "https://www.iium.edu.my",
    "Bank homepage": "https://www.maybank2u.com.my",
    "Fake bank login": "http://maybank2u-secure-login.verify-update.xyz/account/confirm?id=88231",
    "IP-address login page": "http://192.168.10.5/secure-login/verify-account.php",
    "Fake PayPal": "https://paypal.com.account-verify.security-check.info/webscr?cmd=_login",
    "Google search (long legit link)": "https://www.google.com/search?q=intelligent+systems",
}
choice = st.selectbox("Try an example or type your own:", list(examples.keys()))
url = st.text_input("URL to check", value=examples[choice], placeholder="https://example.com/login")

threshold = st.slider("Decision threshold (flag as phishing when probability ≥ threshold)",
                      min_value=0.10, max_value=0.90, value=0.50, step=0.05,
                      help="Lower = catch more phishing but more false alarms. Higher = fewer false alarms.")

# ========================== #
#         PREDICTION         #
# ========================== #
if st.button("Check URL", type="primary"):
    if not url.strip():
        st.warning("Please enter a URL first.")
    else:
        feats = pd.DataFrame([extract_features(url)], columns=FEATURE_NAMES)
        p_phish = float(model.predict_proba(feats)[0, 1])

        if p_phish >= threshold:
            st.error(f"⚠️ **Likely PHISHING**: probability {p_phish:.1%}. Do not enter passwords or banking details.")
        else:
            st.success(f"✅ **Looks legitimate**: phishing probability {p_phish:.1%}.")
        st.progress(min(max(p_phish, 0.0), 1.0), text=f"Phishing probability: {p_phish:.1%}")

        # Simple, human-readable warning signs (rule-based explanation for the user)
        f = feats.iloc[0]
        signs = []
        if f["has_ip"]: signs.append("Uses an IP address instead of a domain name")
        if not f["is_https"]: signs.append("Does not use HTTPS")
        if f["num_suspicious_words"] > 0: signs.append(f"Contains {int(f['num_suspicious_words'])} suspicious word(s) such as 'login', 'verify', 'secure'")
        if f["num_hyphens"] >= 3: signs.append("Many hyphens in the URL")
        if f["num_subdomains"] >= 3: signs.append("Many subdomains (brand name may be hidden in a subdomain)")
        if f["is_shortener"]: signs.append("Uses a URL shortener that hides the real destination")
        if f["num_at"] > 0: signs.append("Contains '@', which can hide the real host")
        if f["url_length"] > 75: signs.append("Very long URL")
        st.subheader("Warning signs found")
        if signs:
            for s in signs:
                st.write("• " + s)
        else:
            st.write("No obvious warning signs in the URL text.")

        with st.expander("Show the 25 features the model used"):
            st.dataframe(feats.T.rename(columns={0: "value"}))

st.caption("BICS 2303 Intelligent Systems, Group 4. Model trained on the PhiUSIIL Phishing URL Dataset (UCI).")
