# How to complete the AI comparison

The AI column is intentionally empty: the ten emails were written by the same AI that helped build this project, so its answers would not be independent.

1. Open a **fresh** chat with an AI tool you actually used (record the tool name).
2. For each email in `data/demo_emails.csv` paste this prompt, followed by sender, subject and body:
   > Classify this fictional email as exactly one of Phishing, Legitimate or Suspicious. List the suspicious indicators and explain in two sentences. Do not use any prior context.
3. Record results in `data/ai_classifications.csv` (`ai_tool`, `ai_prediction`, `ai_indicators`, `ai_explanation`).
4. Compare with the checklist ground truth; write what the AI got wrong in `student_correction` and set `verified_by_students` to `yes`.
5. Run `python -m evaluation.evaluate_demo` (or open the dashboard's demo page) to see the table.
