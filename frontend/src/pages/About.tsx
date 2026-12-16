export default function About() {
  return (
    <div className="max-w-2xl space-y-5 text-sm leading-relaxed text-slate-300">
      <h1 className="text-2xl font-semibold">About SafeLink AI</h1>
      <p>SafeLink AI is a general-purpose link checker. It works on any URL, whether it points to a bank, a shop, a college portal or a social network. It does not verify certificates.</p>
      <h2 className="pt-2 text-lg font-semibold">How it decides</h2>
      <p>The backend validates and normalises the URL, measures 25 lexical features, and scores them with a calibrated classifier chosen from Random Forest, Decision Tree, Logistic Regression, SVM and XGBoost. Rule-based warning signs and optional threat feeds are then combined. A feed listing overrides the model.</p>
      <h2 className="pt-2 text-lg font-semibold">Results</h2>
      <ul className="list-disc space-y-1 pl-5"><li><b className="text-safe">Safe</b>: no warning signs and a low model score.</li><li><b className="text-warn">Suspicious</b>: some warning signs. Do not sign in.</li><li><b className="text-bad">Phishing / malicious</b>: listed by a feed or scored very high.</li><li><b className="text-unk">Unknown</b>: not enough evidence. Not the same as safe.</li></ul>
      <h2 className="pt-2 text-lg font-semibold">Limits</h2>
      <p>No scanner can guarantee a link is safe. New phishing pages are often not listed anywhere yet, and the model sees only the text of the address. SafeLink never opens, downloads or runs anything from the URL you submit.</p>
    </div>
  );
}
