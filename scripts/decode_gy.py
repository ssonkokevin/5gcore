import sys, os
sys.path.insert(0, os.path.join(os.getcwd(), "ocs", "src"))
sys.path.insert(0, os.getcwd())
import ocs_client as oc
import ocs_server as osrv
from corelib.diameter import decode_message

session_id = "ocs-test-session-001"
imsi = "001010000000192"
avps = [
    oc.encode_uint32_avp(oc.AVP_CC_AUTH_APPLICATION_ID, oc.APP_3GPP_Gy),
    oc.encode_utf8_avp(oc.AVP_CC_ORIGIN_HOST, "ocs.core.local"),
    oc.encode_utf8_avp(oc.AVP_CC_ORIGIN_REALM, "core.local"),
    oc.encode_utf8_avp(oc.AVP_SESSION_ID, session_id),
    oc.encode_uint32_avp(oc.AVP_CC_REQUEST_TYPE, oc.CCR_TYPE_INITIAL),
    oc.encode_uint32_avp(oc.AVP_CC_REQUEST_NUMBER, 0),
    oc.encode_grouped_avp(oc.AVP_CC_SUBSCRIPTION_ID, b"".join([
        oc.encode_uint32_avp(450, 1),
        oc.encode_utf8_avp(444, imsi),
    ])),
    oc.encode_utf8_avp(oc.AVP_CC_USER_NAME, imsi),
    oc.encode_utf8_avp(oc.AVP_CC_SERVICE_CONTEXT_ID, "internet@3gpp.org"),
]
ccr_i = oc.build_diameter_message(oc.CCR_CC, 0x80, oc.APP_3GPP_Gy, avps)
print("CCR-I hex:", ccr_i.hex())
print("CCR-I len:", len(ccr_i))

decoded = oc.decode_all_avps(ccr_i)
for a in decoded:
    print(f"  AVP {a['code']} flags=0x{a['flags']:02x} len={a['raw_len']}")

req = decode_message(ccr_i)
mscc = osrv._mscc_granted(rating_group=1, service_identifier=None, granted_units=1000000, validity_time=300)
cca_i = osrv._build_cca(req, 2001, "ocs.core.local", "core.local", extra_avps=[mscc])
print("\nCCA-I hex:", cca_i.hex())
print("CCA-I len:", len(cca_i))

decoded_cca = oc.decode_all_avps(cca_i)
for a in decoded_cca:
    print(f"  AVP {a['code']} flags=0x{a['flags']:02x} len={a['raw_len']} data={a['data'].hex()}")

avps_t = [
    oc.encode_uint32_avp(oc.AVP_CC_AUTH_APPLICATION_ID, oc.APP_3GPP_Gy),
    oc.encode_utf8_avp(oc.AVP_CC_ORIGIN_HOST, "ocs.core.local"),
    oc.encode_utf8_avp(oc.AVP_CC_ORIGIN_REALM, "core.local"),
    oc.encode_utf8_avp(oc.AVP_SESSION_ID, session_id),
    oc.encode_uint32_avp(oc.AVP_CC_REQUEST_TYPE, oc.CCR_TYPE_TERMINATE),
    oc.encode_uint32_avp(oc.AVP_CC_REQUEST_NUMBER, 1),
    oc.encode_utf8_avp(oc.AVP_CC_USER_NAME, imsi),
    oc.encode_utf8_avp(oc.AVP_CC_SERVICE_CONTEXT_ID, "internet@3gpp.org"),
]
ccr_t = oc.build_diameter_message(oc.CCR_CC, 0x80, oc.APP_3GPP_Gy, avps_t)
print("\nCCR-T hex:", ccr_t.hex())
print("CCR-T len:", len(ccr_t))
PYEOF