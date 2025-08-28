#!/usr/bin/env python3
"""
detector_full_Raj_Singh.py

PII Detector & Redactor for Project Guardian 2.0 (candidate: Raj Singh).

Usage:
    python3 detector_full_Raj_Singh.py iscp_pii_dataset.csv --output redacted_output_Raj_Singh.csv
"""
import sys
import csv
import json
import re
import argparse
from copy import deepcopy
from ast import literal_eval

# Regex patterns
RE_PHONE = re.compile(r'\b\d{10}\b')
RE_AADHAR = re.compile(r'(\b\d{4}\s?\d{4}\s?\d{4}\b|\b\d{12}\b)')
RE_PASSPORT = re.compile(r'\b[A-PR-WYa-pr-wy][0-9]{7}\b')  # common passport: 1 letter + 7 digits
RE_EMAIL = re.compile(r'^[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}$')
RE_IPV4 = re.compile(r'\b(?:\d{1,3}\.){3}\d{1,3}\b')

def try_parse_json(text):
    if text is None:
        return {}
    text = str(text).strip()
    if text == '':
        return {}
    try:
        return json.loads(text)
    except Exception:
        try:
            return literal_eval(text)
        except Exception:
            try:
                return json.loads(text.replace("'", '"'))
            except Exception:
                return {}

# Redaction helpers
def mask_phone(s):
    if not s:
        return s
    digits = re.sub(r'\D', '', str(s))
    if len(digits) != 10:
        return "[REDACTED_PII]"
    return digits[:2] + 'XXXXXX' + digits[-2:]

def mask_aadhar(s):
    if not s:
        return s
    digits = re.sub(r'\D', '', str(s))
    if len(digits) != 12:
        return "[REDACTED_PII]"
    return digits[:4] + 'XXXX' + digits[-4:]

def mask_passport(s):
    if not s:
        return s
    s = str(s)
    return s[0] + 'X' * (len(s) - 1)

def mask_upi(s):
    if not s:
        return s
    s = str(s)
    if '@' in s:
        local, domain = s.split('@', 1)
        digits = re.sub(r'\D', '', local)
        if len(digits) == 10:
            masked_local = digits[:2] + 'XXXXXX' + digits[-2:]
        else:
            if len(local) <= 2:
                masked_local = local[0] + 'X'*(len(local)-1)
            else:
                masked_local = local[:2] + 'XXX'
        return masked_local + '@' + domain
    else:
        return "[REDACTED_PII]"

def mask_email(s):
    if not s:
        return s
    s = str(s)
    if '@' not in s:
        return "[REDACTED_PII]"
    local, domain = s.split('@', 1)
    if len(local) <= 2:
        masked_local = local[0] + 'X'*(len(local)-1)
    else:
        masked_local = local[:2] + 'XXX'
    return masked_local + '@' + domain

def mask_name(fullname):
    if not fullname:
        return fullname
    parts = str(fullname).split()
    masked_parts = []
    for p in parts:
        if len(p) <= 1:
            masked_parts.append(p)
        else:
            masked_parts.append(p[0] + 'X'*(len(p)-1))
    return ' '.join(masked_parts)

def mask_ip(ip):
    if not ip:
        return ip
    m = RE_IPV4.search(str(ip))
    if not m:
        return "[REDACTED_PII]"
    parts = str(ip).split('.')
    if len(parts) == 4:
        return '.'.join([parts[0], parts[1], 'X', 'X'])
    else:
        return "[REDACTED_PII]"

def mask_device_id(did):
    if not did:
        return did
    s = str(did)
    if len(s) <= 4:
        return 'X'*len(s)
    return 'X'*(len(s)-4) + s[-4:]

def redact_address(a):
    return "[REDACTED_PII]"

def is_valid_email(s):
    try:
        return bool(RE_EMAIL.match(s))
    except Exception:
        return False

def main():
    parser = argparse.ArgumentParser(description="PII Detector & Redactor")
    parser.add_argument("input_csv", help="Input CSV path")
    parser.add_argument("--output", default="redacted_output_Raj_Singh.csv",
                        help="Output CSV path")
    args = parser.parse_args()

    input_path = args.input_csv
    output_path = args.output

    rows = []
    with open(input_path, newline='', encoding='utf-8') as f:
        reader = csv.DictReader(f)
        # detect the json column
        json_col = None
        for c in reader.fieldnames:
            if c.lower() in ('data_json', 'datajson', 'data_json'):
                json_col = c
                break
        if not json_col:
            json_col = reader.fieldnames[-1]

        for r in reader:
            rows.append((r.get('record_id') or r.get('recordid') or r.get('id'), r.get(json_col)))

    out_rows = []
    stats = {'total':0, 'pii':0, 'standalone':0, 'combinational':0}
    for rec_id, data_text in rows:
        stats['total'] += 1
        data = try_parse_json(data_text)
        data_lc = {k: v for k, v in data.items()}
        standalone = False
        standalone_fields = set()
        combinational_flags = {}
        # Standalone checks
        # Phone
        phone_val = None
        for key in ('phone','contact','mobile','contact_number'):
            if key in data_lc and data_lc.get(key):
                phone_val = data_lc.get(key)
                digits = re.sub(r'\D','',str(phone_val))
                if len(digits) == 10:
                    standalone = True
                    standalone_fields.add(key)
                    break
        # Aadhar
        if 'aadhar' in data_lc and data_lc.get('aadhar'):
            if RE_AADHAR.search(str(data_lc.get('aadhar'))):
                standalone = True
                standalone_fields.add('aadhar')
        # Passport
        if 'passport' in data_lc and data_lc.get('passport'):
            if RE_PASSPORT.search(str(data_lc.get('passport'))):
                standalone = True
                standalone_fields.add('passport')
        # UPI
        if 'upi_id' in data_lc and data_lc.get('upi_id'):
            standalone = True
            standalone_fields.add('upi_id')

        # Combinational checks
        name_present = False
        if 'name' in data_lc and data_lc.get('name'):
            name_val = str(data_lc.get('name')).strip()
            if len(name_val.split()) >= 2:
                combinational_flags['name'] = 'name'
                name_present = True
        if not name_present:
            if data_lc.get('first_name') and data_lc.get('last_name'):
                if str(data_lc.get('first_name')).strip() and str(data_lc.get('last_name')).strip():
                    combinational_flags['name'] = 'first_last'
                    name_present = True

        email_present = False
        if 'email' in data_lc and data_lc.get('email') and is_valid_email(str(data_lc.get('email')).strip()):
            combinational_flags['email'] = 'email'
            email_present = True

        address_present = False
        if data_lc.get('address') and data_lc.get('city') and data_lc.get('pin_code'):
            pin = re.sub(r'\D','',str(data_lc.get('pin_code')))
            if len(pin) >= 3:
                combinational_flags['address'] = 'address'
                address_present = True

        device_present = False
        if data_lc.get('device_id') or data_lc.get('ip_address'):
            if data_lc.get('device_id'):
                combinational_flags['device_id'] = 'device_id'
                device_present = True
            if data_lc.get('ip_address') and RE_IPV4.search(str(data_lc.get('ip_address'))):
                combinational_flags['ip_address'] = 'ip_address'
                device_present = True

        comb_count = len(combinational_flags)
        is_comb_pii = comb_count >= 2

        is_pii = standalone or is_comb_pii
        if is_pii:
            stats['pii'] += 1
            if standalone:
                stats['standalone'] += 1
            if is_comb_pii:
                stats['combinational'] += 1

        redacted = deepcopy(data_lc)

        # Redact standalone fields
        if standalone:
            for fld in list(standalone_fields):
                val = redacted.get(fld)
                if val is None:
                    continue
                if fld in ('phone','contact','mobile','contact_number'):
                    redacted[fld] = mask_phone(val)
                elif fld == 'aadhar':
                    redacted[fld] = mask_aadhar(val)
                elif fld == 'passport':
                    redacted[fld] = mask_passport(val)
                elif fld == 'upi_id':
                    redacted[fld] = mask_upi(val)
                else:
                    redacted[fld] = "[REDACTED_PII]"

        # Redact combinational contributions
        if is_comb_pii:
            if 'name' in combinational_flags:
                if redacted.get('name'):
                    redacted['name'] = mask_name(redacted.get('name'))
                else:
                    fn = redacted.get('first_name')
                    ln = redacted.get('last_name')
                    if fn:
                        redacted['first_name'] = mask_name(fn)
                    if ln:
                        redacted['last_name'] = mask_name(ln)
            if 'email' in combinational_flags and redacted.get('email'):
                redacted['email'] = mask_email(redacted.get('email'))
            if 'address' in combinational_flags:
                redacted['address'] = redact_address(redacted.get('address'))
                if 'pin_code' in redacted and redacted.get('pin_code'):
                    redacted['pin_code'] = 'XXXXXX'
                if 'city' in redacted and redacted.get('city'):
                    redacted['city'] = "[REDACTED_PII]"
            if 'device_id' in combinational_flags and redacted.get('device_id'):
                redacted['device_id'] = mask_device_id(redacted.get('device_id'))
            if 'ip_address' in combinational_flags and redacted.get('ip_address'):
                redacted['ip_address'] = mask_ip(redacted.get('ip_address'))

        # Also redact email when standalone PII exists (to avoid leakage)
        if standalone and redacted.get('email'):
            redacted['email'] = mask_email(redacted.get('email'))

        try:
            redacted_json_text = json.dumps(redacted, ensure_ascii=False)
        except Exception:
            redacted_json_text = str(redacted)

        out_rows.append({
            'record_id': rec_id,
            'redacted_data_json': redacted_json_text,
            'is_pii': str(bool(is_pii))
        })

    # Write output CSV
    with open(output_path, 'w', newline='', encoding='utf-8') as f:
        fieldnames = ['record_id','redacted_data_json','is_pii']
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        for r in out_rows:
            writer.writerow(r)

    print("Processed:", stats['total'])
    print("PII records:", stats['pii'], "(standalone:", stats['standalone'], "combinational:", stats['combinational'], ")")
    print("Output written to:", output_path)

if __name__ == "__main__":
    main()
