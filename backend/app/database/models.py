"""SQLAlchemy ORM models for SentinelFS investigations, partitions, findings, and logs."""

from datetime import datetime, timezone
from sqlalchemy import BigInteger, DateTime, ForeignKey, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.database.database import Base


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


class Investigation(Base):
    __tablename__ = "investigations"

    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    image_filename: Mapped[str] = mapped_column(String(255), nullable=False)
    internal_path: Mapped[str] = mapped_column(String(512), nullable=False)
    image_size: Mapped[int] = mapped_column(BigInteger, nullable=False)
    sha256_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    post_analysis_sha256: Mapped[str | None] = mapped_column(String(64), nullable=True)
    integrity_status: Mapped[str] = mapped_column(String(32), default="PENDING", nullable=False)
    partition_scheme: Mapped[str | None] = mapped_column(String(32), nullable=True)
    upload_timestamp: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, nullable=False)
    analysis_status: Mapped[str] = mapped_column(String(32), default="UPLOADED", nullable=False)
    completion_timestamp: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    error_message: Mapped[str | None] = mapped_column(Text, nullable=True)
    unallocated_regions_json: Mapped[str | None] = mapped_column(Text, nullable=True)

    partitions: Mapped[list["Partition"]] = relationship(
        back_populates="investigation", cascade="all, delete-orphan"
    )
    findings: Mapped[list["Finding"]] = relationship(
        back_populates="investigation", cascade="all, delete-orphan"
    )
    logs: Mapped[list["AnalysisLog"]] = relationship(
        back_populates="investigation", cascade="all, delete-orphan"
    )


class Partition(Base):
    __tablename__ = "partitions"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    investigation_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("investigations.id", ondelete="CASCADE"), nullable=False, index=True
    )
    partition_number: Mapped[int] = mapped_column(Integer, nullable=False)
    start_sector: Mapped[int] = mapped_column(BigInteger, nullable=False)
    end_sector: Mapped[int] = mapped_column(BigInteger, nullable=False)
    size: Mapped[int] = mapped_column(BigInteger, nullable=False)
    partition_type: Mapped[str] = mapped_column(String(128), nullable=False)
    filesystem: Mapped[str] = mapped_column(String(64), nullable=False)
    mount_status: Mapped[str] = mapped_column(String(64), nullable=False)
    encryption_status: Mapped[str] = mapped_column(String(64), nullable=False)
    encryption_format: Mapped[str | None] = mapped_column(String(64), nullable=True)
    encryption_signature: Mapped[str | None] = mapped_column(String(128), nullable=True)
    encryption_confidence: Mapped[str | None] = mapped_column(String(32), nullable=True)
    encryption_evidence: Mapped[str | None] = mapped_column(Text, nullable=True)
    classification: Mapped[str] = mapped_column(String(64), nullable=False)
    visual_category: Mapped[str] = mapped_column(String(32), nullable=False)
    classification_explanation: Mapped[str | None] = mapped_column(Text, nullable=True)
    warnings_json: Mapped[str | None] = mapped_column(Text, nullable=True)

    investigation: Mapped["Investigation"] = relationship(back_populates="partitions")
    findings: Mapped[list["Finding"]] = relationship(back_populates="partition")


class Finding(Base):
    __tablename__ = "findings"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    investigation_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("investigations.id", ondelete="CASCADE"), nullable=False, index=True
    )
    partition_id: Mapped[int | None] = mapped_column(
        Integer, ForeignKey("partitions.id", ondelete="SET NULL"), nullable=True
    )
    finding_code: Mapped[str] = mapped_column(String(32), nullable=False)
    finding_type: Mapped[str] = mapped_column(String(64), nullable=False)
    title: Mapped[str] = mapped_column(String(255), nullable=False)
    severity: Mapped[str] = mapped_column(String(16), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False)
    evidence: Mapped[str] = mapped_column(Text, nullable=False)
    affected_range: Mapped[str] = mapped_column(String(128), nullable=False)
    reason: Mapped[str] = mapped_column(Text, nullable=False)
    recommendation: Mapped[str] = mapped_column(Text, nullable=False)

    investigation: Mapped["Investigation"] = relationship(back_populates="findings")
    partition: Mapped["Partition | None"] = relationship(back_populates="findings")


class AnalysisLog(Base):
    __tablename__ = "analysis_logs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    investigation_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("investigations.id", ondelete="CASCADE"), nullable=False, index=True
    )
    event: Mapped[str] = mapped_column(String(128), nullable=False)
    timestamp: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, nullable=False)
    status: Mapped[str] = mapped_column(String(32), nullable=False)
    details: Mapped[str | None] = mapped_column(Text, nullable=True)

    investigation: Mapped["Investigation"] = relationship(back_populates="logs")
