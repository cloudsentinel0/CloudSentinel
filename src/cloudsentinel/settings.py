"""Every setting, its default and its meaning. The meaning is what the settings page shows."""

import hashlib
import ipaddress
from typing import Annotated, Literal

from pydantic import AfterValidator, BaseModel, ConfigDict, Field


def _account(number: str) -> str:
    if len(number) != 12 or not number.isascii() or not number.isdigit():
        raise ValueError("an account number has 12 digits")
    return number


def _addresses(text: str) -> str:
    return str(ipaddress.ip_network(text, strict=False))


class Settings(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    # Where attackers start
    start_internet: bool = Field(True, description="Anyone, without an AWS account")
    start_anyone: bool = Field(True, description="Some settings let every AWS customer in")
    start_outsiders: bool = Field(True, description="Partners and tools that your policies name")
    start_leaked_keys: bool = Field(False, description="Asks what each key could do. Gives many more ways")

    # What is yours
    own_accounts: tuple[Annotated[str, AfterValidator(_account)], ...] = Field(
        (), description="They don't count as outsiders"
    )
    own_addresses: tuple[Annotated[str, AfterValidator(_addresses)], ...] = Field(
        (), description="Offices and VPNs. A door that only they can use isn't open to the internet"
    )
    important_words: tuple[str, ...] = Field(
        tuple(
            [
                "prod",
                "production",
                "live",
                "payment",
                "api",
                "db",
                "auth",
                "customer",
                "critical",
                "pci",
                "pii",
            ]
        ),
        description="A name with one of these moves up",
    )

    # How far we look
    other_regions: Literal["named", "all"] = Field(
        "named", description="Only regions that a policy names, or every region that is switched on"
    )
    organization_check: bool = Field(
        False, description="For ways we found, AWS says whether your organization blocks them"
    )
    assumed_steps: int = Field(1, ge=0, le=3, description="0 shows only what needs no assumption")
    max_rounds: int = Field(6, ge=1, le=20, description="A safety stop, not a depth")

    # How we read
    max_age_minutes: int = Field(
        0,
        ge=0,
        le=1440,
        description="0: every scan reads everything it needs again. More makes a second scan quicker, but it can miss"
        " what changed in between",
    )
    confirm_after_minutes: int = Field(
        10, ge=0, le=60, description="Facts behind a way that are older are read once more before it is shown"
    )
    workers: int = Field(8, ge=1, le=16, description="Calls at the same time")
    max_rows: int = Field(200_000, ge=1_000, le=2_000_000, description="Most entries per call")

    # AI text
    ai_text: bool = Field(False, description="Each time you press the button, one path goes to Claude")
    ai_model: str = Field("claude-opus-5-6", description="The model that writes the text")
    ai_real_names: bool = Field(
        False, description="Claude then reads the names of your servers and buckets, not stand-ins"
    )

    # Saved data
    keep_scans: int = Field(30, ge=1, le=1_000, description="Per account and region")

    def fingerprint(self) -> str:
        """Saved with each result, so we know which settings it was made with."""
        return hashlib.sha256(self.model_dump_json().encode()).hexdigest()
