from flask import Flask, request, jsonify
from Crypto.Cipher import AES
from Crypto.Util.Padding import pad
import requests
import traceback
from datetime import datetime, timedelta
import my_pb2
from key_iv import AES_KEY, AES_IV
import base64
import json
import urllib.parse

app = Flask(__name__)
session = requests.Session()
app.json.sort_keys = False

# ===== REGION BASED API =====
REGION_APIS = {
    "IND": "https://client.ind.freefiremobile.com/UpdateSocialBasicInfo",
    "BR": "https://clientbp.ggpolarbear.com/UpdateSocialBasicInfo",
    "US": "https://client.us.freefiremobile.com/UpdateSocialBasicInfo",
    "SAC": "https://clientbp.ggpolarbear.com/UpdateSocialBasicInfo",
    "NA": "https://client.us.freefiremobile.com/UpdateSocialBasicInfo",
    "OTHER": "https://clientbp.ggpolarbear.com/UpdateSocialBasicInfo"
}


# ===== OB55 HEADERS =====
HEADERS_TEMPLATE = {
    "User-Agent": "Dalvik/2.1.0 (Linux; U; Android 10; SM-G973F Build/QP1A)",
    "Connection": "Keep-Alive",
    "Accept-Encoding": "gzip",
    "Content-Type": "application/octet-stream",
    "Expect": "100-continue",
    "X-Unity-Version": "2019.4.40f1",
    "X-GA": "v1 1",
    "ReleaseVersion": "OB55",
}


# ===== AES ENCRYPT =====
def encrypt_message(key, iv, plaintext):
    cipher = AES.new(key, AES.MODE_CBC, iv)
    return cipher.encrypt(pad(plaintext, AES.block_size))


# ===== JWT DECODE =====
def decode_jwt(token):
    try:
        payload = token.split(".")[1]
        payload += "=" * (-len(payload) % 4)

        decoded = base64.urlsafe_b64decode(payload)
        data = json.loads(decoded)

        uid = data.get("account_id", "Unknown")
        region = data.get("noti_region", "OTHER")

        return str(uid), str(region)

    except Exception as e:
        print("JWT decode error:", e)
        return "Unknown", "OTHER"


# ===== OB55 PLAYER INFO API =====
def get_player_info(uid, region):
    try:
        url = (
            "https://ff-playerinfo-ob55.vercel.app/info"
            f"?uid={urllib.parse.quote(str(uid))}"
            f"&region={urllib.parse.quote(str(region).lower())}"
        )

        print("Fetching Player Info URL:", url)

        response = session.get(url, timeout=60)

        print("Player Info Status Code:", response.status_code)
        print("Player Info Raw Response:", response.text)

        if response.status_code != 200:
            print("Player Info API returned error:", response.status_code)
            return {
                "nickname": "Unknown Player",
                "release_version": "OB55"
            }

        data = response.json()

        basic_info = data.get("basic_info", {})

        nickname = basic_info.get("nickname") or "Unknown Player"
        api_region = basic_info.get("region") or region.upper()
        release_version = (
            basic_info.get("release_version")
            or data.get("release_version")
            or "OB55"
        )

        print("Extracted Nickname:", nickname)
        print("Extracted Region:", api_region)
        print("Release Version:", release_version)

        return {
            "nickname": nickname,
            "region": api_region,
            "release_version": release_version
        }

    except Exception as e:
        print("Player info error:", e)

        return {
            "nickname": "Unknown Player",
            "region": region.upper(),
            "release_version": "OB55"
        }


# ===== SEND BIO =====
@app.route('/send_bio', methods=['GET'])
def send_bio():
    try:
        token = request.args.get('token')
        bio = request.args.get('bio')

        if not token or not bio:
            return jsonify({
                "status": "error",
                "message": "Missing token or bio"
            }), 400

        # Decode URL encoded bio
        bio = urllib.parse.unquote_plus(bio)

        # ===== GET UID + REGION FROM JWT =====
        uid, region = decode_jwt(token)

        if uid == "Unknown":
            return jsonify({
                "status": "error",
                "message": "Invalid JWT token"
            }), 400

        region = region.upper()

        # ===== GET OB55 PLAYER INFO =====
        player_info = get_player_info(uid, region)

        name = player_info.get("nickname", "Unknown Player")
        player_region = player_info.get("region", region)
        release_version = player_info.get("release_version", "OB55")

        # ===== SELECT REGION API =====
        DATA_API = REGION_APIS.get(
            region,
            REGION_APIS["OTHER"]
        )

        # ===== PROTOBUF =====
        message = my_pb2.Signature()
        message.field2 = 9
        message.field8 = bio
        message.field9 = 1

        encrypted = encrypt_message(
            AES_KEY,
            AES_IV,
            message.SerializeToString()
        )

        # ===== HEADERS =====
        headers = HEADERS_TEMPLATE.copy()
        headers["Authorization"] = f"Bearer {token}"

        # ===== SEND REQUEST =====
        response = session.post(
            DATA_API,
            data=encrypted,
            headers=headers,
            verify=False,
            timeout=15
        )

        if response.status_code != 200:
            return jsonify({
                "status": "error",
                "message": "JWT TOKEN INVALID PLEASE CHECK YOUR JWT TOKEN",
                "code": response.status_code
            })

        # ===== KOLKATA / IST TIME =====
        now_ist = datetime.utcnow() + timedelta(
            hours=5,
            minutes=30
        )

        now = now_ist.strftime(
            "%H:%M:%S %d/%m/%Y"
        )

        # ===== SUCCESS RESPONSE =====
        return jsonify({
            "status": "success",
            "nickname": name,
            "region": player_region,
            "uid": uid,
            "new_bio": bio,
            "response_status_code": response.status_code,
            "response_text": response.text,
            "release_version": release_version,          
            "Client_Version": "1.132.1",
            "api_owner": "XEROX_MODS",            
            "time": now            
        })

    except Exception as e:
        traceback.print_exc()

        return jsonify({
            "status": "error",
            "message": str(e)
        })


# ===== RUN SERVER =====
if __name__ == "__main__":
    app.run(
        host="0.0.0.0",
        port=5000
    )
