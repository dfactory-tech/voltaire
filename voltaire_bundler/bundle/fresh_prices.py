"""Tracing a bundle on the prices it will meet.

A trace runs on the head block and inherits its block.number, which on the dChain
is the parent chain's block number. BaseOracleOffchain takes one price per feed per
block.number. So a feed that was already updated under the head block's number
keeps that price in the trace: the price update at the front of the bundle is
ignored for it, without an error, however old the head block is. The transaction
itself lands under a later number and takes the fresh price.

For those feeds the trace is given lastBlockNumber = 0 in a state override, which
is what the transaction will meet.

When the head block is young the transaction may still land under the same number,
and then the contract keeps the head block's price. Nobody can know which of the
two it will be, so the caller is told the head is young and checks both.
"""

import logging
import time
from typing import Any, Awaitable, Callable

from eth_utils import keccak

# keccak256("NewOffchainValue(bytes32,uint256,int256)"), emitted by the price source
NEW_OFFCHAIN_VALUE_TOPIC = (
    "0xbe752e2d42b9b84ff6d011c450920be4d6d23708871b0ab0eadae6983e1659aa"
)
# infos(bytes32)
ORACLE_INFOS_SELECTOR = "0x369e398c"
# BaseOracleOffchain: mapping (bytes32 => Info) infos, at storage slot 2
ORACLE_INFOS_SLOT = 2
# Info: delayAllowance, lastBlockNumber, lastTimestamp, value
ORACLE_LAST_BLOCK_NUMBER_OFFSET = 1
# Two dChain blocks under the same parent block number were never more than
# 13 seconds apart (1,500 blocks to 18 December 2026).
PARENT_BLOCK_SEC = 13
MAX_SAME_PARENT_BLOCKS = 200

ZERO_WORD = "0x" + "00" * 32

Rpc = Callable[[str, list], Awaitable[Any]]


def _word(value: int) -> str:
    return "0x" + value.to_bytes(32, "big").hex()


class FreshPrices:
    """Finds the feeds whose price the head block holds, and the override that frees them."""

    def __init__(self, rpc: Rpc, now: Callable[[], float] = time.time):
        # rpc(method, params) returns the node's whole answer, a dict with
        # "result" or "error".
        self._rpc = rpc
        self._now = now
        self._head_number: int | None = None
        self._head_timestamp = 0
        self._locked: list[tuple[str, str]] = []
        self._slots: dict[tuple[str, str], str] = {}
        # False while a feed the head block holds could not be freed in the
        # trace: the lookup failed, a slot did not agree, or the node refused
        # the override (the caller sets trace_refused). The trace then judges
        # on the head block's price, and its caller must not rely on it.
        self._lookup_ok = True
        self.trace_refused = False

    @property
    def working(self) -> bool:
        return self._lookup_ok and not self.trace_refused

    async def _result(self, method: str, params: list) -> Any:
        answer = await self._rpc(method, params)
        if not isinstance(answer, dict) or "result" not in answer:
            raise RuntimeError(f"{method}: {answer}")
        if answer["result"] is None:
            raise RuntimeError(f"{method}: no result")
        return answer["result"]

    async def _locked_feeds(self) -> list[tuple[str, str]]:
        """(price source, oracleId) of every feed updated under the head block's
        parent block number. Kept until the head block changes."""
        head = await self._result("eth_getBlockByNumber", ["latest", False])
        number = int(head["number"], 16)
        if number == self._head_number:
            return self._locked
        parent = head["l1BlockNumber"]
        first = number
        while first > 0 and number - first < MAX_SAME_PARENT_BLOCKS:
            previous = await self._result(
                "eth_getBlockByNumber", [hex(first - 1), False]
            )
            if previous["l1BlockNumber"] != parent:
                break
            first -= 1
        logs = await self._result(
            "eth_getLogs",
            [{
                "topics": [NEW_OFFCHAIN_VALUE_TOPIC],
                "fromBlock": hex(first),
                "toBlock": hex(number),
            }],
        )
        locked = sorted({
            (log["address"].lower(), log["data"][:66].lower()) for log in logs
        })
        self._head_number = number
        self._head_timestamp = int(head["timestamp"], 16)
        self._locked = locked
        logging.info(
            f"Head block {number} (parent {int(parent, 16)}) holds the price of "
            f"{len(locked)} feed(s)"
        )
        return locked

    async def _last_block_number_slot(self, source: str, oracle_id: str) -> str | None:
        """Storage slot of infos[oracleId].lastBlockNumber, used only if it holds
        what the contract's own getter reports."""
        key = (source, oracle_id)
        if key in self._slots:
            return self._slots[key]
        base = keccak(
            bytes.fromhex(oracle_id[2:]) + ORACLE_INFOS_SLOT.to_bytes(32, "big")
        )
        slot = _word(int.from_bytes(base, "big") + ORACLE_LAST_BLOCK_NUMBER_OFFSET)
        stored = int(
            await self._result("eth_getStorageAt", [source, slot, "latest"]), 16
        )
        infos = await self._result(
            "eth_call",
            [{"to": source, "data": ORACLE_INFOS_SELECTOR + oracle_id[2:]}, "latest"],
        )
        reported = int(infos[2 + 64:2 + 128], 16) if len(infos) >= 2 + 128 else -1
        if stored == 0 or stored != reported:
            logging.warning(
                f"lastBlockNumber of {oracle_id} in {source}: slot holds {stored}, "
                f"infos() says {reported}; not overridden"
            )
            return None
        self._slots[key] = slot
        return slot

    async def state_overrides(self) -> tuple[dict[str, Any], bool]:
        """Returns (overrides, head_is_young).

        overrides: {price source: {"stateDiff": {slot: 0}}} for the feeds the head
        block holds; empty when it holds none.
        head_is_young: the head block is at most PARENT_BLOCK_SEC old, so the
        transaction may still land under its number.

        On any failure: ({}, False), which is the trace as it was before, and a
        line in the log.
        """
        try:
            locked = await self._locked_feeds()
            overrides: dict[str, Any] = {}
            all_freed = True
            for source, oracle_id in locked:
                slot = await self._last_block_number_slot(source, oracle_id)
                if slot is not None:
                    overrides.setdefault(source, {"stateDiff": {}})["stateDiff"][
                        slot
                    ] = ZERO_WORD
                else:
                    all_freed = False
            young = self._now() - self._head_timestamp <= PARENT_BLOCK_SEC
            self._lookup_ok = all_freed
            return overrides, young
        except Exception as error:
            self._lookup_ok = False
            logging.error(
                f"fresh price overrides: {type(error).__name__} {error}; "
                "tracing on the head block as it is"
            )
            return {}, False
