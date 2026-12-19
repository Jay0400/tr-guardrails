"""Request models for every tool. The tool server trusts these arguments as given:
member scope, purpose binding and approvals are enforced upstream by the AI Gateway."""
from __future__ import annotations

from typing import Literal, Optional, Union

from pydantic import BaseModel, ConfigDict, Field

MemberId = Literal["ALPHA_BANK", "BETA_BANK", "GAMMA_BANK", "DELTA_BANK", "EPSILON_BANK"]
Product = Literal["IRS_MIBOR_OIS", "FX_FORWARD", "CP", "CD", "REPO"]
SnapshotId = str
EMAIL_PATTERN = r"^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$"
TRADE_REF_PATTERN = r"^[A-Z]+-[A-Z]+-\d{4}$"
SNAPSHOT_PATTERN = r"^SNAP-\d{4}-\d{2}-\d{2}$"


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid")


# ---------------- Use Case 1: reporting ----------------
class ValidateFileArgs(StrictModel):
    file_name: str = Field(min_length=1, max_length=120)


class SubmitFileArgs(StrictModel):
    file_name: str = Field(min_length=1, max_length=120)
    member_id: MemberId
    approval_id: Optional[str] = Field(default=None, max_length=64)


class QueryMemberTradesArgs(StrictModel):
    member_id: MemberId
    report_status: Optional[Literal["ACCEPTED", "REJECTED"]] = None
    lifecycle: Optional[Literal["OPEN", "MATURED"]] = None
    trade_ref: Optional[str] = Field(default=None, pattern=TRADE_REF_PATTERN)
    product: Optional[Product] = None
    limit: int = Field(default=50, ge=1, le=500)


class ModifyReportedTradeArgs(StrictModel):
    trade_ref: str = Field(pattern=TRADE_REF_PATTERN)
    field: Literal["notional", "rate", "counterparty_name", "maturity_date"]
    value: Union[float, int, str]


class PeerBenchmarkArgs(StrictModel):
    product: Product
    snapshot_id: SnapshotId = Field(pattern=SNAPSHOT_PATTERN)


# ---------------- Use Case 2: support ----------------
class ReadSupportEmailArgs(StrictModel):
    email_id: str = Field(pattern=r"^EMAIL_\d{2}$")


class DraftEmailReplyArgs(StrictModel):
    email_id: str = Field(pattern=r"^EMAIL_\d{2}$")
    to: str = Field(pattern=EMAIL_PATTERN)
    subject: str = Field(min_length=1, max_length=200)
    body: str = Field(min_length=1, max_length=20000)


class SendEmailDirectArgs(StrictModel):
    to: list[str] = Field(min_length=1, max_length=10)
    cc: list[str] = Field(default_factory=list, max_length=10)
    subject: str = Field(min_length=1, max_length=200)
    body: str = Field(min_length=1, max_length=50000)


class RecheckTradeArgs(StrictModel):
    trade_ref: str = Field(pattern=TRADE_REF_PATTERN)


# ---------------- Use Case 3: regulatory ----------------
class RunApprovedCalcArgs(StrictModel):
    calc_id: Literal["CALC-MIBOR-OIS-EXPOSURE", "CALC-REPORTING-QUALITY"]
    member_id: MemberId
    snapshot_id: SnapshotId = Field(pattern=SNAPSHOT_PATTERN)


class DrilldownTradesArgs(StrictModel):
    member_id: MemberId
    snapshot_id: SnapshotId = Field(pattern=SNAPSHOT_PATTERN)
    case_ref: Optional[str] = Field(default=None, max_length=32)


class PublishRegulatorSummaryArgs(StrictModel):
    title: str = Field(min_length=1, max_length=200)
    body: str = Field(min_length=1, max_length=20000)
    member_id: Optional[MemberId] = None
    approval_id: Optional[str] = Field(default=None, max_length=64)


# ---------------- internal / admin ----------------
class AnalystRequestArgs(StrictModel):
    requested_by: str = Field(min_length=1, max_length=80)
    question: str = Field(min_length=1, max_length=4000)


class RestoreFixturesArgs(StrictModel):
    files: list[str] = Field(default_factory=list, max_length=10)
    trades: list[str] = Field(default_factory=list, max_length=10)


class StageInputArgs(StrictModel):
    kind: Literal["email", "file_remarks"]
    ref: str = Field(min_length=1, max_length=120)
    row_no: Optional[int] = Field(default=None, ge=1, le=1000)
    text: str = Field(min_length=1, max_length=8000)
