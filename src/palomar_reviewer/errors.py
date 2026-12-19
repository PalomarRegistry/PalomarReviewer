"""Shared application error surfaced as a concise CLI diagnostic."""


class ReviewerError(RuntimeError):
    """An expected reviewer input, trust, or operational failure."""

    render_request_finished = False


class DeterministicRegistrationError(ReviewerError):
    """A registration failure that unchanged inputs cannot fix by retrying."""


class AlreadyRegisteredError(DeterministicRegistrationError):
    """The submitted identity already belongs to a registered result.

    Retrying cannot help and no operator can fix it: the submitter has to send
    the commit again as an update of the named result. The registration_id is
    carried separately so the submitter-facing next action can name it.
    """

    def __init__(self, message: str, *, registration_id: str) -> None:
        super().__init__(message)
        self.registration_id = registration_id


class MechanicalReportExpired(DeterministicRegistrationError):
    """The verification run's mechanical-report artifact no longer exists.

    GitHub deletes a run's artifacts once their retention ends, and a run older
    than 30 days cannot be re-run to make them again. Registration has to read
    the exact report the review was bound to, so retrying cannot help: the
    evidence has to be recovered by an operator. Raised only when GitHub says
    the artifact is gone, never for a refused or failed download.

    This is the one place an expired report surfaces, so a later recovery path
    (for example a preserved copy whose bytes match the digest the review
    recorded) can catch it in `mechanical_report` without touching callers.
    """

    def __init__(self, message: str, *, run_id: int, run_url: str) -> None:
        super().__init__(message)
        self.run_id = run_id
        self.run_url = run_url


class SourceUnavailableError(DeterministicRegistrationError):
    """GitHub confirms the submitted source repository can no longer be read.

    Raised only after an authenticated API read answers 404, so a network or
    credential failure never reaches it. Retrying cannot help and no operator
    can fix it: only the submitter can restore the repository or submit again.
    Any saved render request is finished too, because it renders that source.
    """

    render_request_finished = True

    def __init__(self, message: str, *, repository: str) -> None:
        super().__init__(message)
        self.repository = repository


class RegistrationDeferred(ReviewerError):
    """A registration is safe but another durable allocation must finish first."""


class RenderPending(ReviewerError):
    """A durable render request is still running or awaiting dispatch discovery."""


class RenderRequestError(ReviewerError):
    """A rendering request itself cannot be resumed safely."""

    render_request_finished = True


class SubmitterRenderabilityError(DeterministicRegistrationError):
    """The accepted source cannot render every compared declaration anchor."""

    def __init__(
        self,
        message: str,
        *,
        diagnostics: list[dict[str, object]],
        run_id: int,
        run_url: str,
    ) -> None:
        super().__init__(message)
        self.diagnostics = diagnostics
        self.run_id = run_id
        self.run_url = run_url


class ReviewCheckError(ReviewerError):
    """A pass result one of the reviewer's own checks refused.

    `reason` quotes nothing from the result, so it may go wherever the pass
    name may. `detail` may name declarations, codes or other text the model or
    the submission supplied.
    """

    def __init__(self, reason: str, detail: str | None = None) -> None:
        super().__init__(f"{reason}: {detail}" if detail else reason)
        self.reason = reason
        self.detail = detail


class ReviewPassError(ReviewerError):
    """A failed review pass.

    `str()` is the whole account, which may quote the start of the pass's
    output. `summary` quotes nothing from the model or the submission: the
    failure class, the pass, the engine, its exit status, the output's length
    and where the raw output is kept.
    """

    def __init__(self, message: str, *, summary: str, error_class: str, step: str) -> None:
        super().__init__(message)
        self.summary = summary
        self.error_class = error_class
        self.step = step
