"""Build a self-contained, valid vulnerable demo APK for testing apkguard.

The generated APK contains synthetic test artifacts only (no real secrets)
and is structured so androguard parses its binary AndroidManifest.xml, DEX
string pool, assets, and v1 PKCS#7 debug certificate cleanly.
"""

from __future__ import annotations

import base64
import hashlib
import struct
import zipfile
import zlib
from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.serialization import pkcs7
from cryptography.x509.oid import NameOID

ANDROID_NS_URI = "http://schemas.android.com/apk/res/android"
NO_INDEX = 0xFFFFFFFF

# Standard Android attribute resource IDs (ordered to match StringPool prefix)
ANDROID_ATTR_IDS: dict[str, int] = {
    "label": 0x01010001,
    "name": 0x01010003,
    "debuggable": 0x0101000F,
    "exported": 0x01010010,
    "minSdkVersion": 0x0101020C,
    "versionCode": 0x0101021B,
    "versionName": 0x0101021C,
    "targetSdkVersion": 0x01010270,
    "allowBackup": 0x01010280,
    "usesCleartextTraffic": 0x010104EC,
}


def _pad4(data: bytes) -> bytes:
    rem = len(data) % 4
    return data + (b"\x00" * (4 - rem) if rem else b"")


def _encode_uleb128(value: int) -> bytes:
    out = bytearray()
    while True:
        byte = value & 0x7F
        value >>= 7
        if value:
            out.append(byte | 0x80)
        else:
            out.append(byte)
            break
    return bytes(out)


def _encode_utf8_axml_str(text: str) -> bytes:
    raw = text.encode("utf-8")
    char_len = len(text)
    byte_len = len(raw)
    assert char_len < 128 and byte_len < 128
    return bytes([char_len, byte_len]) + raw + b"\x00"


def build_binary_manifest() -> bytes:
    """Construct a valid Android binary XML (AXML) AndroidManifest.xml."""
    strings: list[str] = list(ANDROID_ATTR_IDS.keys())
    str_to_idx: dict[str, int] = {s: i for i, s in enumerate(strings)}

    def intern(value: str) -> int:
        if value not in str_to_idx:
            str_to_idx[value] = len(strings)
            strings.append(value)
        return str_to_idx[value]

    ns_prefix = intern("android")
    ns_uri = intern(ANDROID_NS_URI)

    # Pre-intern element names and string attribute values
    elements = [
        (
            "manifest",
            [
                (None, "package", 0x03, intern("com.example.apkguarddemo")),
                (ns_uri, "versionCode", 0x10, 42),
                (ns_uri, "versionName", 0x03, intern("1.4.2-demo")),
            ],
            [
                (
                    "uses-sdk",
                    [
                        (ns_uri, "minSdkVersion", 0x10, 23),
                        (ns_uri, "targetSdkVersion", 0x10, 33),
                    ],
                    [],
                ),
                (
                    "uses-permission",
                    [(ns_uri, "name", 0x03, intern("android.permission.READ_SMS"))],
                    [],
                ),
                (
                    "uses-permission",
                    [(ns_uri, "name", 0x03, intern("android.permission.INTERNET"))],
                    [],
                ),
                (
                    "uses-permission",
                    [(ns_uri, "name", 0x03, intern("android.permission.RECEIVE_BOOT_COMPLETED"))],
                    [],
                ),
                (
                    "uses-permission",
                    [(ns_uri, "name", 0x03, intern("android.permission.SYSTEM_ALERT_WINDOW"))],
                    [],
                ),
                (
                    "application",
                    [
                        (ns_uri, "label", 0x03, intern("ApkGuard Demo")),
                        (ns_uri, "debuggable", 0x12, 0xFFFFFFFF),
                        (ns_uri, "allowBackup", 0x12, 0xFFFFFFFF),
                        (ns_uri, "usesCleartextTraffic", 0x12, 0xFFFFFFFF),
                    ],
                    [
                        (
                            "activity",
                            [(ns_uri, "name", 0x03, intern(".MainActivity"))],
                            [
                                (
                                    "intent-filter",
                                    [],
                                    [
                                        (
                                            "action",
                                            [(ns_uri, "name", 0x03, intern("android.intent.action.MAIN"))],
                                            [],
                                        ),
                                        (
                                            "category",
                                            [(ns_uri, "name", 0x03, intern("android.intent.category.LAUNCHER"))],
                                            [],
                                        ),
                                    ],
                                )
                            ],
                        ),
                        (
                            "service",
                            [
                                (ns_uri, "name", 0x03, intern(".TelemetrySyncService")),
                                (ns_uri, "exported", 0x12, 0xFFFFFFFF),
                            ],
                            [],
                        ),
                        (
                            "provider",
                            [
                                (ns_uri, "name", 0x03, intern(".LeakContentProvider")),
                                (ns_uri, "exported", 0x12, 0xFFFFFFFF),
                            ],
                            [],
                        ),
                    ],
                ),
            ],
        )
    ]

    # Walk tree to ensure all tag and attribute names are interned before serializing StringPool
    def _intern_tree(node: tuple) -> None:
        tag, attrs, children = node
        intern(tag)
        for _, attr_name, _, _ in attrs:
            intern(attr_name)
        for child in children:
            _intern_tree(child)

    for root_node in elements:
        _intern_tree(root_node)

    # 1. StringPool chunk (0x0001)
    encoded_strings = [_encode_utf8_axml_str(s) for s in strings]
    offsets: list[int] = []
    blob = bytearray()
    for item in encoded_strings:
        offsets.append(len(blob))
        blob.extend(item)
    blob_padded = _pad4(bytes(blob))

    sp_header_size = 28
    strings_start = sp_header_size + 4 * len(strings)
    sp_chunk_size = strings_start + len(blob_padded)
    string_pool_chunk = (
        struct.pack(
            "<HHIIIIII",
            0x0001,  # RES_STRING_POOL_TYPE
            sp_header_size,
            sp_chunk_size,
            len(strings),
            0,  # styleCount
            0x00000100,  # UTF8_FLAG
            strings_start,
            0,  # stylesStart
        )
        + struct.pack(f"<{len(offsets)}I", *offsets)
        + blob_padded
    )

    # 2. ResourceMap chunk (0x0180)
    res_ids = list(ANDROID_ATTR_IDS.values())
    res_map_chunk = struct.pack(
        f"<HHI{len(res_ids)}I",
        0x0180,  # RES_XML_RESOURCE_MAP_TYPE
        8,
        8 + 4 * len(res_ids),
        *res_ids,
    )

    # 3. XML element tree chunks
    xml_chunks = bytearray()
    xml_chunks.extend(
        struct.pack(
            "<HHIIIII",
            0x0100,  # RES_XML_START_NAMESPACE_TYPE
            16,
            24,
            1,
            NO_INDEX,
            ns_prefix,
            ns_uri,
        )
    )

    line_counter = [2]

    def _emit_node(node: tuple) -> None:
        tag, attrs, children = node
        line = line_counter[0]
        line_counter[0] += 1
        tag_idx = str_to_idx[tag]

        attr_bytes = bytearray()
        for attr_ns, attr_name, val_type, val_data in attrs:
            ns_i = attr_ns if attr_ns is not None else NO_INDEX
            name_i = str_to_idx[attr_name]
            raw_i = val_data if val_type == 0x03 else NO_INDEX
            attr_bytes.extend(
                struct.pack(
                    "<IIIHBB I".replace(" ", ""),
                    ns_i,
                    name_i,
                    raw_i,
                    8,
                    0,
                    val_type,
                    val_data,
                )
            )

        start_size = 36 + len(attr_bytes)
        xml_chunks.extend(
            struct.pack(
                "<HHIIIIIHHHHHH",
                0x0102,  # RES_XML_START_ELEMENT_TYPE
                16,
                start_size,
                line,
                NO_INDEX,
                NO_INDEX,
                tag_idx,
                0x0014,
                0x0014,
                len(attrs),
                0,
                0,
                0,
            )
        )
        xml_chunks.extend(attr_bytes)

        for child in children:
            _emit_node(child)

        xml_chunks.extend(
            struct.pack(
                "<HHIIIII",
                0x0103,  # RES_XML_END_ELEMENT_TYPE
                16,
                24,
                line,
                NO_INDEX,
                NO_INDEX,
                tag_idx,
            )
        )

    for root_node in elements:
        _emit_node(root_node)

    xml_chunks.extend(
        struct.pack(
            "<HHIIIII",
            0x0101,  # RES_XML_END_NAMESPACE_TYPE
            16,
            24,
            line_counter[0],
            NO_INDEX,
            ns_prefix,
            ns_uri,
        )
    )

    body = string_pool_chunk + res_map_chunk + bytes(xml_chunks)
    total_size = 8 + len(body)
    return struct.pack("<HHI", 0x0003, 8, total_size) + body


def build_minimal_dex(strings: list[str]) -> bytes:
    """Construct a minimal valid DEX 035 binary containing the supplied string pool."""
    sorted_strings = sorted(set(strings))
    header_size = 112
    string_ids_off = header_size
    data_start = string_ids_off + 4 * len(sorted_strings)

    data_blob = bytearray()
    offsets: list[int] = []
    for s in sorted_strings:
        offsets.append(data_start + len(data_blob))
        utf8 = s.encode("utf-8")
        data_blob.extend(_encode_uleb128(len(s)))
        data_blob.extend(utf8)
        data_blob.append(0)

    padded_data = _pad4(bytes(data_blob))
    map_off = data_start + len(padded_data)

    # Minimal DEX MapList so androguard loads string_ids and string_data_items
    map_items = [
        (0x0000, 0, 1, 0),  # TYPE_HEADER_ITEM
        (0x0001, 0, len(sorted_strings), string_ids_off),  # TYPE_STRING_ID_ITEM
        (0x2002, 0, len(sorted_strings), data_start),  # TYPE_STRING_DATA_ITEM
        (0x1000, 0, 1, map_off),  # TYPE_MAP_LIST
    ]
    map_list = bytearray(struct.pack("<I", len(map_items)))
    for item_type, unused, count, offset in map_items:
        map_list.extend(struct.pack("<HHII", item_type, unused, count, offset))

    file_size = map_off + len(map_list)

    # Build header with placeholder checksum/signature first
    header = bytearray(
        struct.pack(
            "<8sI20sIIIIIIIIIIIIIIIIIIII",
            b"dex\n035\x00",
            0,  # checksum placeholder
            b"\x00" * 20,  # signature placeholder
            file_size,
            header_size,
            0x12345678,  # ENDIAN_CONSTANT
            0,
            0,  # link_size, link_off
            map_off,
            len(sorted_strings),
            string_ids_off,
            0,
            0,  # type_ids
            0,
            0,  # proto_ids
            0,
            0,  # field_ids
            0,
            0,  # method_ids
            0,
            0,  # class_defs
            len(padded_data) + len(map_list),
            data_start,
        )
    )

    string_id_table = struct.pack(f"<{len(offsets)}I", *offsets)
    full = bytearray(bytes(header) + string_id_table + padded_data + bytes(map_list))

    sha1 = hashlib.sha1(full[32:]).digest()
    full[12:32] = sha1
    adler = zlib.adler32(full[12:]) & 0xFFFFFFFF
    struct.pack_into("<I", full, 8, adler)
    return bytes(full)


def _sign_jar_v1(entries: dict[str, bytes]) -> dict[str, bytes]:
    """Generate META-INF/MANIFEST.MF, CERT.SF, and CERT.RSA (debug X.509 cert)."""
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = issuer = x509.Name(
        [
            x509.NameAttribute(NameOID.COMMON_NAME, "Android Debug"),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Android"),
            x509.NameAttribute(NameOID.COUNTRY_NAME, "US"),
        ]
    )
    now = datetime.now(timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=3650))
        .sign(key, hashes.SHA256())
    )

    manifest_lines = ["Manifest-Version: 1.0", "Created-By: apkguard demo builder", ""]
    sf_entries: list[str] = []
    for name, content in sorted(entries.items()):
        digest_b64 = base64.b64encode(hashlib.sha256(content).digest()).decode("ascii")
        section = f"Name: {name}\r\nSHA-256-Digest: {digest_b64}\r\n\r\n"
        manifest_lines.append(f"Name: {name}")
        manifest_lines.append(f"SHA-256-Digest: {digest_b64}")
        manifest_lines.append("")
        section_digest = base64.b64encode(
            hashlib.sha256(section.encode("utf-8")).digest()
        ).decode("ascii")
        sf_entries.append(f"Name: {name}\r\nSHA-256-Digest: {section_digest}\r\n\r\n")

    manifest_bytes = "\r\n".join(manifest_lines).encode("utf-8")
    manifest_sha256 = base64.b64encode(hashlib.sha256(manifest_bytes).digest()).decode("ascii")
    sf_bytes = (
        "Signature-Version: 1.0\r\n"
        f"SHA-256-Digest-Manifest: {manifest_sha256}\r\n"
        "Created-By: apkguard demo builder\r\n\r\n"
        + "".join(sf_entries)
    ).encode("utf-8")

    pkcs7_der = (
        pkcs7.PKCS7SignatureBuilder()
        .set_data(sf_bytes)
        .add_signer(cert, key, hashes.SHA256())
        .sign(serialization.Encoding.DER, [pkcs7.PKCS7Options.DetachedSignature])
    )

    return {
        "META-INF/MANIFEST.MF": manifest_bytes,
        "META-INF/CERT.SF": sf_bytes,
        "META-INF/CERT.RSA": pkcs7_der,
    }


def build_demo_apk(output_path: Path) -> Path:
    """Create the synthetic vulnerable demo APK at `output_path`."""
    demo_jwt = (
        "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9."
        "eyJzdWIiOiJkZW1vLXVzZXIiLCJyb2xlIjoiYWRtaW4ifQ."
        "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
    )
    dex_bytes = build_minimal_dex(
        [
            "Lcom/example/apkguarddemo/MainActivity;",
            "AKIAIOSFODNN7EXAMPLE",
            "AIzaSyDummyKey1234567890abcdefghijklmno",
            "https://apkguard-demo-app.firebaseio.com/users.json",
            "http://api.insecure-demo.example.com/v1/login",
            "http://schemas.android.com/apk/res/android",
            demo_jwt,
        ]
    )

    entries: dict[str, bytes] = {
        "AndroidManifest.xml": build_binary_manifest(),
        "classes.dex": dex_bytes,
        "assets/config.json": (
            '{\n'
            '  "stripe_key": "sk_live_51DemoPlaceholderKey1234567890abcdef",\n'
            '  "slack_webhook": "https://hooks.slack.com/services/T00000000/B00000000/DemoWebhookToken12345678",\n'
            '  "telemetry_url": "http://telemetry.insecure-demo.example.com/collect"\n'
            '}\n'
        ).encode("utf-8"),
        "assets/stage2.dex": b"dex\n035\x00dummy-secondary-payload",
        "lib/arm64-v8a/libjiagu.so": b"\x7fELFdummy-packer-marker",
    }
    meta_inf = _sign_jar_v1(entries)

    output_path.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(output_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name, data in {**entries, **meta_inf}.items():
            zf.writestr(name, data)

    return output_path


if __name__ == "__main__":
    dest = Path(__file__).resolve().parents[1] / "examples" / "demo-vulnerable.apk"
    created = build_demo_apk(dest)
    print(f"Created demo APK: {created} ({created.stat().st_size} bytes)")
