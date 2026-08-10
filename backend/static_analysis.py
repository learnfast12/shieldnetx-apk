from androguard.core.apk import APK

DANGEROUS_COMBOS = [
    (("android.permission.READ_SMS", "android.permission.INTERNET"), "OTP/Credential theft and exfiltration", "CRITICAL"),
    (("android.permission.BIND_ACCESSIBILITY_SERVICE",), "Overlay attack / Keylogger", "CRITICAL"),
    (("android.permission.RECEIVE_BOOT_COMPLETED", "android.permission.FOREGROUND_SERVICE"), "Persistence mechanism", "HIGH"),
    (("android.permission.REQUEST_INSTALL_PACKAGES",), "Dropper malware / Secondary payload", "HIGH"),
    (("android.permission.READ_CONTACTS", "android.permission.SEND_SMS"), "SMS spam propagation (FluBot-style)", "MEDIUM"),
    (("android.permission.CAMERA", "android.permission.RECORD_AUDIO", "android.permission.INTERNET"), "Spyware / RAT capability", "HIGH"),
]

BANKING_KEYWORDS = ["UPI", "IFSC", "AADHAAR", "OTP", "PIN", "CVV", "NETBANKING"]

def analyze_apk(filepath: str) -> dict:
    apk = APK(filepath)
    permissions = set(apk.get_permissions())

    matched_combos = []
    for combo, attack, risk in DANGEROUS_COMBOS:
        if all(p in permissions for p in combo):
            matched_combos.append({"permissions": list(combo), "attack": attack, "risk": risk})

    strings_blob = " ".join(apk.get_files())
    banking_hits = [kw for kw in BANKING_KEYWORDS if kw.lower() in strings_blob.lower()]

    return {
        "package_name": apk.get_package(),
        "app_name": apk.get_app_name(),
        "version": apk.get_androidversion_name(),
        "min_sdk": apk.get_min_sdk_version(),
        "target_sdk": apk.get_target_sdk_version(),
        "permissions": sorted(list(permissions)),
        "dangerous_combos": matched_combos,
        "banking_keyword_hits": banking_hits,
        "is_signed": apk.is_signed(),
        "cert_subjects": [str(c) for c in apk.get_certificates_der_v2()] if apk.is_signed_v2() else [],
    }
