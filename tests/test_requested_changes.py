import unittest

from palomar_reviewer.requested_changes import distinctive_words, error_backed_requests

# Findings and requests shaped like the ones synthesis writes: the request
# rewords its finding rather than copying it.
ERROR = {
    "severity": "error",
    "message": (
        "The abstract says the theorem bounds the CGLMP deficit by a multiple of "
        "nonprojectivity, which reads as an upper bound on the deficit. Lean proves a "
        "lower bound: the Fourier-phase value minus the Bell value is at least a positive "
        "multiple of nonprojectivity."
    ),
}
WARNING = {
    "severity": "warning",
    "message": (
        "The docstring for Gundersen8.meromorphic_eight describes the fibers as codiscrete. "
        "In Mathlib, a codiscrete set has a closed discrete complement, so the union of the "
        "three fibers over each value is closed and discrete."
    ),
}
SECOND_ERROR = {
    "severity": "error",
    "message": (
        "The source list classifies the selected result as original even though it includes "
        "an independent proof of Postnikov's Theorem 11.3. Record the submission as "
        "source-based and cite Postnikov's theorem as independently-proves."
    ),
}
ERROR_REQUEST = (
    "Describe the CGLMP result as a lower bound on the Fourier-phase value minus the Bell "
    "value in terms of nonprojectivity."
)
WARNING_REQUEST = (
    "Revise the docstring for Gundersen8.meromorphic_eight to say that the three fibers "
    "over each value form a closed discrete set."
)


class ErrorBackedRequestsTest(unittest.TestCase):
    def test_a_request_only_a_warning_backs_is_dropped(self):
        self.assertEqual(
            error_backed_requests([ERROR_REQUEST, WARNING_REQUEST], [ERROR, WARNING]),
            [ERROR_REQUEST],
        )

    def test_requests_an_error_backs_are_all_kept_in_order(self):
        source_request = (
            "Record source-based provenance and cite Postnikov's Theorem 11.3 as "
            "independently-proves."
        )
        requests = [source_request, ERROR_REQUEST]
        self.assertEqual(
            error_backed_requests(requests, [ERROR, WARNING, SECOND_ERROR]), requests
        )

    def test_a_request_grouping_an_error_with_a_warning_is_kept_whole(self):
        grouped = (
            "Revise the docstring for Gundersen8.meromorphic_eight to describe the three "
            "fibers over each value as a closed discrete set. Describe the CGLMP result as a "
            "lower bound on the Fourier-phase value in terms of nonprojectivity."
        )
        self.assertEqual(error_backed_requests([grouped], [ERROR, WARNING]), [grouped])

    def test_a_request_resembling_no_finding_is_kept(self):
        # A terse paraphrase can share almost nothing with the finding it comes
        # from; only a request a warning finding positively backs is dropped.
        terse = "In lean/formalization.yaml, use d_{n-1}^{0,n} for Theorem 4."
        self.assertEqual(
            error_backed_requests([terse, WARNING_REQUEST], [ERROR, WARNING]), [terse]
        )

    def test_without_an_error_finding_nothing_is_requested(self):
        self.assertEqual(error_backed_requests([WARNING_REQUEST, "Anything."], [WARNING]), [])
        self.assertEqual(error_backed_requests([ERROR_REQUEST], []), [])

    def test_every_error_finding_keeps_the_request_that_addresses_it_best(self):
        # This request shares more of its words with the warning than with the
        # error, but it is the only one that addresses the error at all.
        error = {
            "severity": "error",
            "message": "The abstract omits the hypothesis that the field has characteristic zero.",
        }
        warning = {
            "severity": "warning",
            "message": (
                "The abstract calls the étale cover classification classical without a citation "
                "for the étale cover theorem over an algebraically closed field."
            ),
        }
        request = (
            "State in the abstract that the étale cover classification needs a field of "
            "characteristic zero, and cite the classical étale cover theorem."
        )
        self.assertEqual(error_backed_requests([request], [error, warning]), [request])
        self.assertEqual(
            error_backed_requests([request, ERROR_REQUEST], [error, warning, ERROR]),
            [request, ERROR_REQUEST],
        )

    def test_common_editorial_words_do_not_tie_a_request_to_a_finding(self):
        self.assertEqual(distinctive_words("Revise the README and the abstract."), frozenset())
        self.assertIn("gundersen8.meromorphic_eight", distinctive_words(WARNING["message"]))


if __name__ == "__main__":
    unittest.main()
