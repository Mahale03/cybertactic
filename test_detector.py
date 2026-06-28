"""Quick checks for the heuristic engine. Run: python test_detector.py"""

from pathlib import Path

from detector import analyze_email

HERE = Path(__file__).parent


def run():
    phish = analyze_email((HERE / "samples" / "phishing.eml").read_text(), is_eml=True)
    legit = analyze_email((HERE / "samples" / "legit.eml").read_text(), is_eml=True)

    print(f"phishing sample -> {phish['verdict']} ({phish['score']})")
    print(f"legit sample    -> {legit['verdict']} ({legit['score']})")

    assert phish["score"] >= 70, "phishing sample should score high"
    assert phish["verdict"] == "phishing"
    assert legit["score"] < 40, "legit sample should score low"
    assert legit["verdict"] == "legitimate"

    # Spoofed-link detection present.
    cats = {f["category"] for f in phish["heuristics"]["findings"]}
    assert "url" in cats and "sender" in cats and "authentication" in cats

    # Body-only paste (no headers) still works.
    body = analyze_email("Click http://bit.ly/x to verify your account password now!")
    assert body["score"] > 0

    print("\nAll assertions passed.")


if __name__ == "__main__":
    run()
