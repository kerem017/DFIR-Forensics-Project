"""
DFIR Forensics Formatters
Veri formatlama fonksiyonları
"""

from datetime import datetime, timedelta
from typing import Optional, Union
import re


def format_bytes(size_bytes: int, precision: int = 2) -> str:
    """
    Byte değerini okunabilir formata çevir
    
    Args:
        size_bytes: Byte cinsinden boyut
        precision: Ondalık hassasiyet
    
    Returns:
        Formatlanmış string (örn: "1.5 GB")
    """
    if size_bytes < 0:
        return "Invalid size"
    
    if size_bytes == 0:
        return "0 B"
    
    units = ['B', 'KB', 'MB', 'GB', 'TB', 'PB', 'EB']
    unit_index = 0
    size = float(size_bytes)
    
    while size >= 1024 and unit_index < len(units) - 1:
        size /= 1024
        unit_index += 1
    
    if unit_index == 0:  # Bytes
        return f"{int(size)} {units[unit_index]}"
    else:
        return f"{size:.{precision}f} {units[unit_index]}"


def format_timestamp(
    timestamp: Union[datetime, str, float],
    format_str: str = "%Y-%m-%d %H:%M:%S",
    include_timezone: bool = False,
    relative: bool = False
) -> str:
    """
    Timestamp'i okunabilir formata çevir
    
    Args:
        timestamp: datetime nesnesi, ISO string veya Unix timestamp
        format_str: Çıktı formatı
        include_timezone: Timezone bilgisi eklensin mi
        relative: Göreli zaman (5 dakika önce gibi)
    
    Returns:
        Formatlanmış timestamp string
    """
    # String ise parse et
    if isinstance(timestamp, str):
        try:
            # ISO format
            timestamp = datetime.fromisoformat(timestamp.replace('Z', '+00:00'))
        except ValueError:
            # Diğer formatları dene
            formats = [
                "%Y-%m-%d %H:%M:%S",
                "%Y-%m-%d %H:%M:%S.%f",
                "%d/%m/%Y %H:%M:%S",
                "%m/%d/%Y %H:%M:%S"
            ]
            for fmt in formats:
                try:
                    timestamp = datetime.strptime(timestamp, fmt)
                    break
                except ValueError:
                    continue
            else:
                return str(timestamp)  # Parse edilemezse orijinali döndür
    
    # Unix timestamp ise dönüştür
    elif isinstance(timestamp, (int, float)):
        timestamp = datetime.fromtimestamp(timestamp)
    
    if relative:
        return format_relative_time(timestamp)
    
    result = timestamp.strftime(format_str)
    
    if include_timezone and hasattr(timestamp, 'tzinfo') and timestamp.tzinfo:
        result += f" {timestamp.tzinfo}"
    
    return result


def format_relative_time(dt: datetime, reference: Optional[datetime] = None) -> str:
    """
    Göreli zaman formatı
    
    Args:
        dt: Hedef datetime
        reference: Referans datetime (varsayılan: şimdi)
    
    Returns:
        Göreli zaman string (örn: "5 dakika önce")
    """
    if reference is None:
        reference = datetime.now()
    
    diff = reference - dt
    
    if diff.total_seconds() < 0:
        # Gelecek
        diff = -diff
        suffix = "sonra"
    else:
        suffix = "önce"
    
    seconds = int(diff.total_seconds())
    
    if seconds < 60:
        return f"{seconds} saniye {suffix}"
    elif seconds < 3600:
        minutes = seconds // 60
        return f"{minutes} dakika {suffix}"
    elif seconds < 86400:
        hours = seconds // 3600
        return f"{hours} saat {suffix}"
    elif seconds < 604800:
        days = seconds // 86400
        return f"{days} gün {suffix}"
    elif seconds < 2592000:
        weeks = seconds // 604800
        return f"{weeks} hafta {suffix}"
    elif seconds < 31536000:
        months = seconds // 2592000
        return f"{months} ay {suffix}"
    else:
        years = seconds // 31536000
        return f"{years} yıl {suffix}"


def format_duration(
    seconds: Union[int, float, timedelta],
    short: bool = False
) -> str:
    """
    Süreyi okunabilir formata çevir
    
    Args:
        seconds: Saniye veya timedelta
        short: Kısa format (1h 30m vs 1 saat 30 dakika)
    
    Returns:
        Formatlanmış süre string
    """
    if isinstance(seconds, timedelta):
        seconds = seconds.total_seconds()
    
    seconds = int(seconds)
    
    if seconds < 0:
        return "Invalid duration"
    
    if seconds == 0:
        return "0s" if short else "0 saniye"
    
    parts = []
    
    # Yıl
    years = seconds // 31536000
    if years > 0:
        parts.append(f"{years}y" if short else f"{years} yıl")
        seconds %= 31536000
    
    # Gün
    days = seconds // 86400
    if days > 0:
        parts.append(f"{days}d" if short else f"{days} gün")
        seconds %= 86400
    
    # Saat
    hours = seconds // 3600
    if hours > 0:
        parts.append(f"{hours}h" if short else f"{hours} saat")
        seconds %= 3600
    
    # Dakika
    minutes = seconds // 60
    if minutes > 0:
        parts.append(f"{minutes}m" if short else f"{minutes} dakika")
        seconds %= 60
    
    # Saniye
    if seconds > 0:
        parts.append(f"{seconds}s" if short else f"{seconds} saniye")
    
    return " ".join(parts)


def format_number(
    number: Union[int, float],
    precision: int = 2,
    thousands_separator: str = ",",
    decimal_separator: str = "."
) -> str:
    """
    Sayıyı okunabilir formata çevir
    
    Args:
        number: Sayı
        precision: Ondalık hassasiyet
        thousands_separator: Binlik ayırıcı
        decimal_separator: Ondalık ayırıcı
    
    Returns:
        Formatlanmış sayı string
    """
    if isinstance(number, float):
        formatted = f"{number:,.{precision}f}"
    else:
        formatted = f"{number:,}"
    
    # Separatörleri değiştir
    if thousands_separator != "," or decimal_separator != ".":
        formatted = formatted.replace(",", "TEMP")
        formatted = formatted.replace(".", decimal_separator)
        formatted = formatted.replace("TEMP", thousands_separator)
    
    return formatted


def format_percentage(
    value: float,
    total: Optional[float] = None,
    precision: int = 1
) -> str:
    """
    Yüzde formatı
    
    Args:
        value: Değer veya yüzde
        total: Toplam (belirtilirse value/total hesaplanır)
        precision: Ondalık hassasiyet
    
    Returns:
        Yüzde string (örn: "75.5%")
    """
    if total is not None and total > 0:
        percentage = (value / total) * 100
    else:
        percentage = value
    
    return f"{percentage:.{precision}f}%"


def format_hash(hash_value: str, truncate: int = 0) -> str:
    """
    Hash değerini formatla
    
    Args:
        hash_value: Hash string
        truncate: Kısaltma uzunluğu (0 = kısaltma yok)
    
    Returns:
        Formatlanmış hash
    """
    if not hash_value:
        return "N/A"
    
    if truncate > 0 and len(hash_value) > truncate:
        return f"{hash_value[:truncate//2]}...{hash_value[-truncate//2:]}"
    
    return hash_value.lower()


def format_ip(ip_address: str, mask_last_octet: bool = False) -> str:
    """
    IP adresini formatla
    
    Args:
        ip_address: IP adresi
        mask_last_octet: Son okteti maskele (GDPR için)
    
    Returns:
        Formatlanmış IP
    """
    if not ip_address:
        return "N/A"
    
    if mask_last_octet:
        parts = ip_address.split('.')
        if len(parts) == 4:
            return f"{parts[0]}.{parts[1]}.{parts[2]}.xxx"
    
    return ip_address


def format_severity(severity: str) -> str:
    """
    Güvenlik seviyesini formatla
    
    Args:
        severity: Seviye string
    
    Returns:
        Emoji ile formatlanmış seviye
    """
    severity_map = {
        "critical": "🔴 CRITICAL",
        "high": "🟠 HIGH",
        "medium": "🟡 MEDIUM",
        "low": "🟢 LOW",
        "info": "🔵 INFO"
    }
    
    return severity_map.get(severity.lower(), severity.upper())


def format_status(status: str) -> str:
    """
    Durum değerini formatla
    
    Args:
        status: Durum string
    
    Returns:
        Emoji ile formatlanmış durum
    """
    status_map = {
        "success": "✅ Success",
        "failed": "❌ Failed",
        "pending": "⏳ Pending",
        "running": "🔄 Running",
        "completed": "✔️ Completed",
        "error": "⚠️ Error",
        "warning": "⚠️ Warning"
    }
    
    return status_map.get(status.lower(), status)


def format_log_entry(
    timestamp: str,
    level: str,
    source: str,
    message: str,
    max_message_length: int = 100
) -> str:
    """
    Log girişini formatla
    
    Args:
        timestamp: Zaman damgası
        level: Log seviyesi
        source: Kaynak
        message: Mesaj
        max_message_length: Maksimum mesaj uzunluğu
    
    Returns:
        Formatlanmış log satırı
    """
    # Mesajı kısalt
    if len(message) > max_message_length:
        message = message[:max_message_length-3] + "..."
    
    level_colors = {
        "DEBUG": "",
        "INFO": "",
        "WARNING": "[!]",
        "ERROR": "[X]",
        "CRITICAL": "[!!!]"
    }
    
    prefix = level_colors.get(level.upper(), "")
    
    return f"{timestamp} | {level:8} | {source:20} | {prefix} {message}"


def truncate_string(text: str, max_length: int, suffix: str = "...") -> str:
    """
    String'i kısalt
    
    Args:
        text: Orijinal metin
        max_length: Maksimum uzunluk
        suffix: Kısaltma eki
    
    Returns:
        Kısaltılmış string
    """
    if len(text) <= max_length:
        return text
    
    return text[:max_length - len(suffix)] + suffix


def format_table_row(columns: list, widths: list, separator: str = " | ") -> str:
    """
    Tablo satırı formatla
    
    Args:
        columns: Sütun değerleri
        widths: Sütun genişlikleri
        separator: Sütun ayırıcı
    
    Returns:
        Formatlanmış satır
    """
    formatted_columns = []
    
    for i, (col, width) in enumerate(zip(columns, widths)):
        col_str = str(col)
        if len(col_str) > width:
            col_str = col_str[:width-3] + "..."
        formatted_columns.append(col_str.ljust(width))
    
    return separator.join(formatted_columns)
