"""The user profile embedded in decrypted Packet Tracer XML, and its fields."""

import re
from xml.sax.saxutils import escape

# XML keys for relevant fields of the <USER_PROFILE> element.
FIELD_NAME = "NAME"
FIELD_EMAIL = "EMAIL"
FIELD_INFO = "ADDITIONAL_INFO"

PROFILE_RE = re.compile(rb'<USER_PROFILE>.*?</USER_PROFILE>', re.S)

def _field_re(field):
    """Regex for <FIELD>value</FIELD> inside a <USER_PROFILE> element."""
    tag = field.encode("utf-8")
    return re.compile(rb'(<' + tag + rb'>)([^<]*)(</' + tag + rb'>)')

def _find_field_values(xml, field):
    """Current value of the profile field in each <USER_PROFILE> element."""
    values = []
    for profile in PROFILE_RE.finditer(xml):
        values.extend(m[1].decode("utf-8", "replace")
                      for m in _field_re(field).findall(profile.group(0)))
    return values

def _edit_field(xml, field, new_value):
    """Set the profile's <FIELD> value. Returns (patched_xml, old_value). """
    field_re = _field_re(field)
    profile_m = PROFILE_RE.search(xml)
    if profile_m is None:
        raise ValueError("no user profile found in this file")
    profile = profile_m.group(0)

    found = field_re.findall(profile)
    if not found:
        raise ValueError(f"the profile has no <{field}> field")

    patched = field_re.sub(rb'\1' + escape(new_value).encode("utf-8") + rb'\3',
                           profile, count=1)
    old_value = found[0][1].decode("utf-8", "replace")
    return xml[:profile_m.start()] + patched + xml[profile_m.end():], old_value

def find_profile_names(xml):
    return _find_field_values(xml, FIELD_NAME)

def find_profile_emails(xml):
    return _find_field_values(xml, FIELD_EMAIL)

def find_profile_infos(xml):
    return _find_field_values(xml, FIELD_INFO)

def edit_profile_name(xml, new_name):
    return _edit_field(xml, FIELD_NAME, new_name)

def edit_profile_email(xml, new_email):
    return _edit_field(xml, FIELD_EMAIL, new_email)

def edit_profile_info(xml, new_info):
    return _edit_field(xml, FIELD_INFO, new_info)
