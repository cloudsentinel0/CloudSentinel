"""The accounts that were scanned, and what was read there."""

from fastapi import APIRouter

from cloudsentinel.account.coverage import coverage
from cloudsentinel.api.context import Context
from cloudsentinel.api.routes.results import nothing_scanned
from cloudsentinel.api.schemas import AccountLine, ScanLine, ScannedRegion
from cloudsentinel.engine.result import Coverage
from cloudsentinel.ids import split_account_id
from cloudsentinel.store.replies import last_answers
from cloudsentinel.store.results import last_result
from cloudsentinel.store.scans import account_names, scans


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
        """With what each gap means, once the newest scan has a result."""
        found = last_result(context.store, account, region)
        newest = next(
            (s for s in scans(context.store, account=account) if s.region == region and s.calls), None
        )
        if found and newest and found.scan_id == newest.id:
            return found.coverage
        answers = last_answers(context.store, account, region)
        if answers is None:
            raise nothing_scanned()
        return coverage(answers)

    return routes
