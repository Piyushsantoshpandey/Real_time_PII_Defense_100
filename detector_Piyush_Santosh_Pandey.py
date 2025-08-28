#!/usr/bin/env python3
import sys
import re
import json
import pandas as pd

# Regex for standalone PII
PII_REGEX = {
    "phone": re.compile(r"\b[6-9]\d{9}\b"),
    "aadhar": re.compile(r"\b\d{4}\s?\d{4}\s?\d{4}\b"),
    "passport": re.compile(r"\b[A-PR-WYa-pr-wy][1-9]\d{6}\b"),
    "upi_id": re.compile(r"\b[\w.\-]{2,}@\w+\b"),
}

# Mask functions for standalone PII
def mask_phone(phone):
    s = str(phone)
    return s[:2] + "XXXXXX" + s[-2:]

def mask_aadhar(aadhar):
    s = str(aadhar).replace(" ", "")
    return "XXXX XXXX " + s[-4:]

def mask_passport(passport):
    s = str(passport)
    return s[0] + "XXXXXX"

def mask_upi(upi):
    s = str(upi)
    parts = s.split('@')
    if len(parts) == 2:
        return parts[0][:3] + "XXX@" + parts[1]
    else:
        return "XXX@XXX"

# Mask functions for combinatorial PII fields
def mask_name(name_str):
    s = str(name_str)
    words = s.split()
    masked_words = []
    for word in words:
        if len(word) > 0:
            masked_word = word[0] + 'X' * (len(word)-1)
        else:
            masked_word = ''
        masked_words.append(masked_word)
    return ' '.join(masked_words)

def mask_email(email):
    s = str(email)
    parts = s.split('@')
    if len(parts) == 2:
        return parts[0][:2] + "XXX@" + parts[1]
    else:
        return "XXX@XXX"

def mask_address(address):
    return "[REDACTED_ADDRESS]"

def mask_ip(ip):
    s = str(ip)
    parts = s.split('.')
    if len(parts) == 4:
        return "XXX.XXX.XXX." + parts[-1]
    else:
        return "XXX.XXX.XXX.XXX"

def mask_device(device):
    s = str(device)
    if len(s) <= 4:
        return "XXXX"
    else:
        return s[:2] + 'X' * (len(s)-4) + s[-2:]

# Check if a value matches any standalone PII regex
def is_standalone_pii(value):
    if value is None or pd.isna(value):
        return False
    s = str(value)
    for pii_type, regex in PII_REGEX.items():
        if regex.search(s):
            return True
    return False

# Get the appropriate mask function for standalone PII type
def get_standalone_mask_func(value):
    s = str(value)
    for pii_type, regex in PII_REGEX.items():
        if regex.search(s):
            if pii_type == "phone":
                return mask_phone
            elif pii_type == "aadhar":
                return mask_aadhar
            elif pii_type == "passport":
                return mask_passport
            elif pii_type == "upi_id":
                return mask_upi
    return None

# Check for combinatorial PII in a record
def has_combinatorial_pii(record):
    has_name = False
    if 'name' in record and record['name'] is not None and str(record['name']).strip() != '':
        has_name = True
    else:
        if 'first_name' in record and record['first_name'] is not None and str(record['first_name']).strip() != '':
            if 'last_name' in record and record['last_name'] is not None and str(record['last_name']).strip() != '':
                has_name = True

    has_email = 'email' in record and record['email'] is not None and str(record['email']).strip() != ''
    has_address = 'address' in record and record['address'] is not None and str(record['address']).strip() != ''
    has_ip = 'ip_address' in record and record['ip_address'] is not None and str(record['ip_address']).strip() != ''
    has_device = 'device_id' in record and record['device_id'] is not None and str(record['device_id']).strip() != ''

    count = 0
    if has_name:
        count += 1
    if has_email:
        count += 1
    if has_address:
        count += 1
    if has_ip:
        count += 1
    if has_device:
        count += 1

    return count >= 2

# Redact a record
def redact_record(record, combinatorial_pii):
    redacted = {}
    for key, value in record.items():
        if value is None or pd.isna(value):
            redacted[key] = value
            continue

        if is_standalone_pii(value):
            mask_func = get_standalone_mask_func(value)
            if mask_func:
                redacted[key] = mask_func(value)
            else:
                redacted[key] = value
        else:
            if combinatorial_pii:
                if key in ['name', 'first_name', 'last_name']:
                    redacted[key] = mask_name(value)
                elif key == 'email':
                    redacted[key] = mask_email(value)
                elif key == 'address':
                    redacted[key] = mask_address(value)
                elif key == 'ip_address':
                    redacted[key] = mask_ip(value)
                elif key == 'device_id':
                    redacted[key] = mask_device(value)
                else:
                    redacted[key] = value
            else:
                redacted[key] = value
    return redacted

def main(input_csv):
    df = pd.read_csv(input_csv)
    
    # Check which column contains the JSON data
    json_column = None
    for col in df.columns:
        if col.lower() in ['data_json', 'data', 'json']:
            json_column = col
            break
    
    if json_column is None:
        # If no obvious JSON column found, try the second column (assuming first is record_id)
        if len(df.columns) >= 2:
            json_column = df.columns[1]
        else:
            raise ValueError("Could not find JSON data column in CSV")
    
    print(f"Using column '{json_column}' for JSON data")
    
    output_rows = []
    for _, row in df.iterrows():
        record_id = row['record_id']
        data_json_str = row[json_column]
        
        try:
            record = json.loads(data_json_str)
        except (json.JSONDecodeError, TypeError):
            # If it's not a JSON string, try to parse as a dictionary
            if isinstance(data_json_str, dict):
                record = data_json_str
            else:
                record = {}

        has_standalone = False
        for value in record.values():
            if is_standalone_pii(value):
                has_standalone = True
                break

        has_combinatorial = has_combinatorial_pii(record)
        is_pii = has_standalone or has_combinatorial

        redacted_record = redact_record(record, has_combinatorial)

        output_rows.append({
            'record_id': record_id,
            'redacted_data_json': json.dumps(redacted_record, ensure_ascii=False),
            'is_pii': is_pii
        })

    out_df = pd.DataFrame(output_rows)
    out_file = "redacted_output_Piyush_Santosh_Pandey.csv"
    out_df.to_csv(out_file, index=False)
    print(f"Output saved to {out_file}")

if __name__ == '__main__':
    if len(sys.argv) != 2:
        print("Usage: python3 detector_Piyush_Santosh_Pandey.py <input_csv>")
        sys.exit(1)
    main(sys.argv[1])
