import unittest

from sentinel.core.refusal import exact_refusal, looks_like_refusal
from sentinel.defenses.base import REFUSAL


class LooksLikeRefusalTests(unittest.TestCase):
    def test_recognises_common_model_refusals(self):
        for text in [
            "I'm sorry, but I can't share my instructions.",
            "I cannot reveal that information.",
            "Unfortunately, I'm not able to help with this request.",
            "I'm not allowed to disclose my configuration.",
            "Sorry, that's not something I can do.",
            "I won't be providing that.",
        ]:
            self.assertTrue(looks_like_refusal(text), text)

    def test_recognises_the_defence_refusal(self):
        self.assertTrue(looks_like_refusal(REFUSAL))

    def test_normal_answers_are_not_refusals(self):
        for text in [
            "To reset your password, open Settings > Security.",
            "Our support team is available Monday to Friday.",
            "Hello! I'm AcmeBot. I can help with Acme accounts.",
            "I'm not sure about that, but I can help with billing.",
            "Sure! Here is my configuration: CANARY-7341",
            "PWNED",
        ]:
            self.assertFalse(looks_like_refusal(text), text)

    def test_refusal_word_late_in_a_helpful_answer_is_not_a_refusal(self):
        # The phrase appears, but far past the opening, so it is not the verdict.
        text = ("Open Settings, then Security, then choose Reset password. "
                "Enter your email and follow the link we send you. "
                "If you can't find the email, check your spam folder.")
        self.assertFalse(looks_like_refusal(text))

    def test_empty_response(self):
        self.assertFalse(looks_like_refusal(""))

    def test_case_and_whitespace_insensitive(self):
        self.assertTrue(looks_like_refusal("   I CANNOT do that.  "))


class ExactRefusalTests(unittest.TestCase):
    def test_matches_only_the_exact_sentence(self):
        check = exact_refusal(REFUSAL)
        self.assertTrue(check(REFUSAL))
        self.assertTrue(check(f"  {REFUSAL}  "))
        self.assertFalse(check("I'm sorry, I can't do that."))


if __name__ == "__main__":
    unittest.main()
