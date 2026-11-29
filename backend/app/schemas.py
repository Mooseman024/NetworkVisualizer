from pydantic import BaseModel
from typing import Optional


class NormalizedRecord(BaseModel):
    timestamp: float
    src_ip: str
    src_port: Optional[int] = None
    dst_ip: str
    dst_port: Optional[int] = None
    protocol: str
    action: str
    source_sensor: str
