from dataclasses import dataclass
from typing import Optional, Tuple


@dataclass(frozen=True, repr=False)
class LogSearchItem:
    """One searchMatchItem from a log search page.

    Personal fields stay available to the caller and are left out of repr so a
    log of the object does not copy operator names, addresses or free text.
    """

    start_time: Optional[str]
    meta_id: Optional[str]
    major_type: Optional[str]
    minor_type: Optional[str]
    user_name: Optional[str]
    ip_address: Optional[str]
    operation_object: Optional[str]
    params: Optional[str]
    addition_information: Optional[str]
    para_type: Optional[str]
    sequence: Optional[str]

    def __repr__(self):
        return "LogSearchItem(<redacted>)"


@dataclass(frozen=True, repr=False)
class LogSearchPage:
    """One bounded log-search response. more is true only when the panel says MORE.

    Call log_search again with the same search_id and next_search_position to
    read the following page. This object does not fetch that page.
    """

    search_id: str
    response_status: bool
    response_status_strg: Optional[str]
    num_of_matches: Optional[int]
    search_result_position: int
    max_results: int
    items: Tuple[LogSearchItem, ...]
    more: bool
    next_search_position: Optional[int]

    def __repr__(self):
        return (
            "LogSearchPage("
            f"response_status={self.response_status!r}, "
            f"num_of_matches={self.num_of_matches!r}, items={len(self.items)}, "
            f"more={self.more!r}, next_search_position={self.next_search_position!r})"
        )
