from pydantic import BaseModel, Field
from typing import Optional, Dict, Any, List
from datetime import datetime

class Event(BaseModel):
    event_id: str
    ts: datetime
    src: str
    host_id: str
    user_id: Optional[str] = None
    category: str
    att_ck: List[str] = Field(default_factory=list, alias="att&ck")
    body: Dict[str, Any]
