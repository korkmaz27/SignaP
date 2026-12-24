from typing import Tuple
"""
Pure-Python PDF 1.4 Audit Report Generator.
Generates an official signed audit report for the Range Batch Verification feature.
Zero external pip dependencies.
"""

from datetime import datetime, timedelta, timezone
import os
import tempfile
from typing import Dict, Any, List, Optional
from integrity_verifier.core.crypto import sign_bytes, compute_hash, DEFAULT_SIG_ALGO
from integrity_verifier.engine.range_verifier import RangeVerificationResult


def tr_time(iso: str, only_time: bool = False) -> str:
    """UTC record time -> Türkiye time (UTC+3) for display; unknown formats are returned unchanged."""
    try:
        t = datetime.strptime(iso, "%Y-%m-%dT%H:%M:%SZ") + timedelta(hours=3)
    except (TypeError, ValueError):
        return iso
    return t.strftime("%H:%M:%S" if only_time else "%d.%m.%Y %H:%M:%S")


class PDFBuilder:
    """Low-level PDF 1.4 canvas and document builder."""

    def __init__(self, page_width: float = 595.28, page_height: float = 841.89):
        self.width = page_width
        self.height = page_height
        self.pages: List[List[str]] = []
        self._curr_page: List[str] = []
        self._new_page()

    def _new_page(self) -> None:
        if self._curr_page:
            self.pages.append(self._curr_page)
        self._curr_page = []

    def draw_text(
        self,
        text: str,
        x: float,
        y: float,
        font: str = "F1",
        size: float = 10.0,
        color: tuple = (0.0, 0.0, 0.0)
    ) -> None:
        # Sanitize text for PDF latin1 string (escape parentheses and backslashes)
        # Transliterate unicode chars if needed for standard Type 1 Helvetica font
        clean_text = self._sanitize_latin1(text)
        r, g, b = color
        self._curr_page.append(
            f"BT {r:.2f} {g:.2f} {b:.2f} rg /{font} {size:.1f} Tf {x:.2f} {y:.2f} Td ({clean_text}) Tj ET"
        )

    def draw_rect(
        self,
        x: float,
        y: float,
        w: float,
        h: float,
        fill_color: Optional[tuple] = None,
        stroke_color: Optional[tuple] = None,
        line_width: float = 1.0
    ) -> None:
        ops = []
        if fill_color:
            r, g, b = fill_color
            ops.append(f"{r:.2f} {g:.2f} {b:.2f} rg")
        if stroke_color:
            r, g, b = stroke_color
            ops.append(f"{r:.2f} {g:.2f} {b:.2f} RG {line_width:.1f} w")
        ops.append(f"{x:.2f} {y:.2f} {w:.2f} {h:.2f} re")
        if fill_color and stroke_color:
            ops.append("B")
        elif fill_color:
            ops.append("f")
        elif stroke_color:
            ops.append("S")
        self._curr_page.append(" ".join(ops))

    def draw_line(
        self,
        x1: float,
        y1: float,
        x2: float,
        y2: float,
        stroke_color: tuple = (0.7, 0.7, 0.7),
        line_width: float = 0.5
    ) -> None:
        r, g, b = stroke_color
        self._curr_page.append(
            f"{r:.2f} {g:.2f} {b:.2f} RG {line_width:.1f} w {x1:.2f} {y1:.2f} m {x2:.2f} {y2:.2f} l S"
        )

    def _sanitize_latin1(self, s: str) -> str:
        # Standard replacements for Turkish / special chars for Type 1 fonts
        replacements = {
            "ğ": "g", "Ğ": "G", "ı": "i", "İ": "I", "ş": "s", "Ş": "S",
            "ç": "c", "Ç": "C", "ö": "o", "Ö": "O", "ü": "u", "Ü": "U"
        }
        for k, v in replacements.items():
            s = s.replace(k, v)
        # Escape PDF string literals
        s = s.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")
        return s.encode("latin1", errors="replace").decode("latin1")

    def build_bytes(self) -> bytes:
        if self._curr_page:
            self.pages.append(self._curr_page)
            self._curr_page = []

        total_pages = len(self.pages)
        body = []
        offsets = []

        header = b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n"

        def add_obj(content: str) -> int:
            offsets.append(sum(len(b) for b in body) + len(header))
            obj_num = len(offsets)
            body.append(f"{obj_num} 0 obj\n{content}\nendobj\n".encode("latin1"))
            return obj_num

        # 1: Catalog
        catalog_obj = add_obj("<< /Type /Catalog /Pages 2 0 R >>")
        # 2: Pages (forward declaration)
        pages_obj = add_obj("") # will fill later

        # Fonts: F1 = Helvetica, F2 = Helvetica-Bold, F3 = Courier
        f1_obj = add_obj("<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>")
        f2_obj = add_obj("<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >>")
        f3_obj = add_obj("<< /Type /Font /Subtype /Type1 /BaseFont /Courier /Encoding /WinAnsiEncoding >>")

        font_res = f"<< /Font << /F1 {f1_obj} 0 R /F2 {f2_obj} 0 R /F3 {f3_obj} 0 R >> >>"

        page_objs = []
        for i, p_ops in enumerate(self.pages):
            # Page footer
            footer_text = self._sanitize_latin1(f"Sayfa {i+1} / {total_pages} - Dogrulama Platformu")
            p_ops.append(f"BT 0.5 0.5 0.5 rg /F1 8 Tf 240 25 Td ({footer_text}) Tj ET")

            stream_content = "\n".join(p_ops).encode("latin1")
            stream_obj = add_obj(
                f"<< /Length {len(stream_content)} >>\nstream\n{stream_content.decode('latin1')}\nendstream"
            )
            p_obj = add_obj(
                f"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 {self.width} {self.height}] /Contents {stream_obj} 0 R /Resources {font_res} >>"
            )
            page_objs.append(p_obj)

        # Update Pages object (obj 2)
        kids_str = " ".join(f"{po} 0 R" for po in page_objs)
        pages_content = f"2 0 obj\n<< /Type /Pages /Kids [{kids_str}] /Count {len(page_objs)} >>\nendobj\n"
        body[1] = pages_content.encode("latin1")

        # Recalculate offsets after updating obj 2
        offsets = []
        cur_off = len(header)
        for b in body:
            offsets.append(cur_off)
            cur_off += len(b)

        xref_offset = cur_off
        xref = [f"xref\n0 {len(offsets) + 1}\n0000000000 65535 f \n"]
        for off in offsets:
            xref.append(f"{off:010d} 00000 n \n")
        xref_str = "".join(xref)

        trailer = f"trailer\n<< /Size {len(offsets) + 1} /Root 1 0 R >>\nstartxref\n{xref_offset}\n%%EOF\n"

        return header + b"".join(body) + xref_str.encode("latin1") + trailer.encode("latin1")


class AuditReportPDFGenerator:
    def __init__(self, platform_priv_key_pem: str, platform_pub_key_pem: str):
        self.platform_priv_key_pem = platform_priv_key_pem
        self.platform_pub_key_pem = platform_pub_key_pem

    def generate_report_pdf(
        self,
        result: RangeVerificationResult,
        username: str = "security_auditor",
        output_path: Optional[str] = None
    ) -> Tuple[bytes, str]:
        """
        Generates official audit PDF and detached cryptographic signature.
        Returns (pdf_bytes, signature_hex).
        """
        builder = PDFBuilder()

        # ---------------- Page 1 ----------------
        # Header Banner
        builder.draw_rect(0, 770, 595.28, 72, fill_color=(0.10, 0.18, 0.36))
        builder.draw_text("ARALIK TOPLU DOGRULAMA DENETIM RAPORU", 40, 808, font="F2", size=15, color=(1, 1, 1))
        builder.draw_text("Platform Butunluk ve Degismezlik Kanit Belgesi (Elasticsearch 9.5x)", 40, 788, font="F1", size=9, color=(0.8, 0.85, 0.95))

        # Status Badge Colors
        status_colors = {
            "DOGRULANDI": ((0.12, 0.65, 0.28), (1, 1, 1)),
            "DOGRULANDI (YETKILI DEGISIKLIKLER ICERIYOR)": ((0.10, 0.45, 0.75), (1, 1, 1)),
            "KISMEN DOGRULANDI": ((0.85, 0.55, 0.10), (1, 1, 1)),
            "BOZULMA TESPIT EDILDI": ((0.85, 0.15, 0.15), (1, 1, 1)),
            "DOGRULANAMADI (ERISIM HATASI)": ((0.6, 0.2, 0.7), (1, 1, 1))
        }
        badge_bg, badge_fg = status_colors.get(result.status.replace("Ğ", "G").replace("İ", "I"), ((0.5, 0.5, 0.5), (1, 1, 1)))

        # Executive Summary Box
        builder.draw_rect(40, 665, 515.28, 90, fill_color=(0.96, 0.97, 0.99), stroke_color=(0.85, 0.88, 0.92), line_width=1)
        builder.draw_text("GENEL DOGRULAMA DURUMU:", 55, 732, font="F2", size=10, color=(0.2, 0.2, 0.2))

        # Status badge box
        builder.draw_rect(225, 724, 315, 22, fill_color=badge_bg)
        builder.draw_text(result.status, 235, 731, font="F2", size=10, color=badge_fg)

        builder.draw_text(f"Kaynak / Stream: {result.source} (Partition {result.partition})", 55, 705, font="F1", size=9)
        builder.draw_text(f"Talep Edilen Aralik: {tr_time(result.requested_range['start_time'])} - {tr_time(result.requested_range['end_time'])} (Turkiye saati)", 55, 690, font="F1", size=9)
        builder.draw_text(f"Fiilen Dogrulanan:  {tr_time(result.actual_verified_range['start_time'])} - {tr_time(result.actual_verified_range['end_time'])}", 55, 675, font="F2", size=9)

        # Audit Metadata Box
        builder.draw_rect(40, 580, 515.28, 75, fill_color=(1, 1, 1), stroke_color=(0.88, 0.90, 0.94))
        builder.draw_text("DENETIM BILGILERI", 55, 638, font="F2", size=9, color=(0.3, 0.3, 0.3))
        builder.draw_line(55, 632, 540, 632, stroke_color=(0.9, 0.9, 0.9))

        builder.draw_text(f"Denetimi Yapan: {username}", 55, 618, font="F1", size=8.5)
        builder.draw_text(f"Islem Zamani:   {tr_time(result.verified_at)}", 55, 603, font="F1", size=8.5)
        builder.draw_text(f"Toplam Pencere: {result.total_windows} (Dogrulanan: {result.verified_windows_count}, Muhur Bekleyen: {result.awaiting_seal_count})", 55, 588, font="F1", size=8.5)

        builder.draw_text(f"Bozulma Sayisi:       {result.corruption_count}", 320, 618, font="F2", size=8.5, color=(0.8, 0, 0) if result.corruption_count else (0, 0, 0))
        builder.draw_text(f"Yetkili Degisiklik:   {result.authorized_alterations_count}", 320, 603, font="F1", size=8.5)
        builder.draw_text(f"Kapsam Disi Olaylar:  {result.out_of_scope_events_count}", 320, 588, font="F1", size=8.5)

        # Table Header
        builder.draw_rect(40, 540, 515.28, 22, fill_color=(0.20, 0.28, 0.44))
        builder.draw_text("Pencere ID", 45, 547, font="F2", size=8, color=(1, 1, 1))
        builder.draw_text("Zaman Araligi (TR)", 160, 547, font="F2", size=8, color=(1, 1, 1))
        builder.draw_text("Olay", 320, 547, font="F2", size=8, color=(1, 1, 1))
        builder.draw_text("WORM", 360, 547, font="F2", size=8, color=(1, 1, 1))
        builder.draw_text("Durum", 430, 547, font="F2", size=8, color=(1, 1, 1))

        # Table Rows
        y = 522
        for w in result.windows[:15]:
            bg_color = (0.97, 0.98, 1.0) if (len(result.windows) % 2 == 0) else (1, 1, 1)
            builder.draw_rect(40, y - 4, 515.28, 18, fill_color=bg_color)
            builder.draw_text(w.window_id[:18], 45, y, font="F3", size=7)
            builder.draw_text(f"{tr_time(w.start_time, True)} - {tr_time(w.end_time, True)}", 160, y, font="F1", size=7.5)
            builder.draw_text(str(w.event_count), 320, y, font="F1", size=7.5)
            builder.draw_text(w.worm_status, 360, y, font="F1", size=7)

            status_c = (0.8, 0, 0) if "BOZULMA" in w.status else ((0, 0.6, 0.2) if "DOGRULANDI" in w.status else (0.4, 0.4, 0.4))
            builder.draw_text(w.status[:22], 430, y, font="F2", size=7, color=status_c)
            y -= 18

        # ---------------- Page 2: Cryptographic Signatures & Verification ----------------
        builder._new_page()

        builder.draw_rect(40, 780, 515.28, 25, fill_color=(0.10, 0.18, 0.36))
        builder.draw_text("KRIPTOGRAFIK KANIT VE IMZA BELGESI", 50, 789, font="F2", size=10, color=(1, 1, 1))

        builder.draw_text("Guven Modeli ve Imza Dogrulama", 40, 755, font="F2", size=11, color=(0.1, 0.1, 0.1))
        builder.draw_text(
            "Bu denetim raporu ve icerdigi tum Merkle kokleri platformun ozel anahtari ile imzalanmistir.",
            40, 740, font="F1", size=8.5, color=(0.3, 0.3, 0.3)
        )

        # Tech Details Box
        builder.draw_rect(40, 590, 515.28, 135, fill_color=(0.97, 0.98, 0.99), stroke_color=(0.85, 0.88, 0.92))
        builder.draw_text("TEKNIK KRIPTOGRAFİK DETAYLAR", 55, 708, font="F2", size=9, color=(0.2, 0.2, 0.2))
        builder.draw_line(55, 702, 540, 702, stroke_color=(0.88, 0.90, 0.94))

        builder.draw_text("Hash Algoritmasi    : SHA-256 (NIST FIPS 180-4)", 55, 686, font="F3", size=8)
        builder.draw_text("Imza Algoritmasi    : ECDSA secp256r1-SHA256 (RFC 5480)", 55, 671, font="F3", size=8)
        builder.draw_text("Kanoniklestirme      : RFC 8785 JSON Canonicalization Scheme (JCS)", 55, 656, font="F3", size=8)
        builder.draw_text("Merkle Agaci Formati: RFC 6962 Domain Separation (Leaf 0x00, Node 0x01)", 55, 641, font="F3", size=8)
        builder.draw_text("Elasticsearch Surum : 9.5.x (Tier-Agnostic, PIT, allow_partial_search_results=false)", 55, 626, font="F3", size=8)
        builder.draw_text(f"WORM Depolama Durumu: {'Etkin (Object Lock)' if result.has_critical_worm_alarm or any(w.worm_status == 'MATCH' for w in result.windows) else 'Yapilandirilmadi'}", 55, 611, font="F3", size=8)

        # Authorized Alterations Box (if any)
        if result.authorized_alterations_count > 0:
            builder.draw_rect(40, 480, 515.28, 95, fill_color=(0.96, 0.98, 0.96), stroke_color=(0.7, 0.85, 0.7))
            builder.draw_text("YETKILI DEGISIKLIKLER (KVKK / REINDEX)", 55, 558, font="F2", size=9, color=(0.1, 0.5, 0.2))
            builder.draw_line(55, 552, 540, 552, stroke_color=(0.8, 0.9, 0.8))
            builder.draw_text(f"Toplam Yetkili Degisiklik: {result.authorized_alterations_count} adet onayli islem tespit edildi.", 55, 536, font="F1", size=8.5)
            builder.draw_text("Her islem DPO/Yetkili tarafindan imzalanmis hukuki gerekceye baglanmistir.", 55, 521, font="F1", size=8.5)
            builder.draw_text("Bu degisiklikler yetkisiz veri bozulmasi kapsaminda degerlendirilmemistir.", 55, 506, font="F1", size=8.5)

        # Platform Signature Box at bottom
        builder.draw_rect(40, 80, 515.28, 100, fill_color=(0.95, 0.97, 1.0), stroke_color=(0.75, 0.82, 0.95), line_width=1)
        builder.draw_text("PLATFORM ELEKTRONIK MUHRU VE IMZASI", 55, 163, font="F2", size=9, color=(0.1, 0.2, 0.4))
        builder.draw_line(55, 157, 540, 157, stroke_color=(0.8, 0.85, 0.95))

        builder.draw_text("Bu PDF raporun tamami ve icerigi platform ozel anahtari ile kriptografik olarak imzalanmistir.", 55, 142, font="F1", size=8)
        builder.draw_text("Denetci bu PDF belgesini paket icindeki 'public_key.pem' ve 'report.pdf.sig' ile dogrulayabilir:", 55, 128, font="F1", size=8)
        builder.draw_text("openssl dgst -sha256 -verify public_key.pem -signature report.pdf.sig report.pdf", 55, 110, font="F3", size=7.5, color=(0.1, 0.2, 0.5))
        builder.draw_text("Durum: ELEKTRONIK OLARAK MUHURLENMIS VE GECERLI", 55, 93, font="F2", size=8.5, color=(0.12, 0.65, 0.28))

        pdf_bytes = builder.build_bytes()

        # Sign the PDF bytes with platform private key
        sig_hex = sign_bytes(pdf_bytes, self.platform_priv_key_pem, DEFAULT_SIG_ALGO)

        if output_path:
            with open(output_path, "wb") as f:
                f.write(pdf_bytes)
            sig_path = output_path + ".sig"
            with open(sig_path, "wb") as f:
                f.write(bytes.fromhex(sig_hex))

        return pdf_bytes, sig_hex
