"""The accounts that were scanned, and what was read there."""

from fastapi import APIRouter

from cloudsentinel.account.coverage import Coverage, coverage
from cloudsentinel.api.context import Context
from cloudsentinel.api.schemas import AccountLine, ScanLine, ScannedRegion
from cloudsentinel.errors import UserProblem
from cloudsentinel.ids import split_account_id
from cloudsentinel.store.replies import last_answers
from cloudsentinel.store.scans import account_names


def inside(context: Context) -> APIRouter:
    routes = APIRouter()

    @routes.get("/accounts")
    def accounts() -> list[AccountLine]:
        """Newest scan first, accounts and regions alike."""
        newest: dict[str, dict[str, ScanLine]] = {}
        for line in context.runner.lines():
            newest.setdefault(line.account, {}).setdefault(line.region, line)
        names = account_names(context.store)
        return [
            AccountLine(
                id=account,
                number=split_account_id(account)[1],
                name=names.get(account),
                regions=[ScannedRegion(region=region, last_scan=line) for region, line in regions.items()],
            )
            for account, regions in newest.items()
        ]

    @routes.get("/accounts/{account}/coverage")
    def what_we_read(account: str, region: str) -> Coverage:
        answers = last_answers(context.store, account, region)
        if answers is None:
            raise UserProblem("no_result", "Nothing was scanned here yet.", "Start a scan.")
        return coverage(answers)

    return routes
