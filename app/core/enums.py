"""Єдині enum системи (ТЗ 4.1, ПЗ 1.3 / 2.3). Інших статусів не вводити."""
from enum import Enum


class ProcessingStatus(str, Enum):
    PENDING = "PENDING"
    ANALYZING = "ANALYZING"
    COMPLETED = "COMPLETED"


class Verdict(str, Enum):
    SAFE = "SAFE"
    SUSPICIOUS = "SUSPICIOUS"
    DANGEROUS = "DANGEROUS"


class ModeratorDecision(str, Enum):
    APPROVED = "APPROVED"
    BLOCKED = "BLOCKED"


class UserRole(str, Enum):
    USER = "USER"
    ADMIN = "ADMIN"
    MODERATOR = "MODERATOR"
