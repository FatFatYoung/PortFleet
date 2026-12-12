# -*- coding: utf-8 -*-
"""PortFleet certgen.py - HTTPS 端口证书三模式：auto 自签 / file 提供 / ca 自建签发"""
import os, sys, json, datetime, socket, ipaddress
from admin import T   # 用户可见文案双语化（2026-12-12 杨总"肯定都要双语化"）；仅被 admin 懒加载，无环

try:
    from cryptography import x509
    from cryptography.x509.oid import NameOID
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
except ImportError:
    print('[cert] cryptography not installed'); sys.exit(1)

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
if getattr(sys, 'frozen', False):
    BASE_DIR = os.path.join(os.path.dirname(sys.executable), 'src')
CONFIG_PATH = os.path.join(BASE_DIR, 'config.json')
CERTS_DIR = os.path.join(BASE_DIR, 'certs')
CA_KEY = os.path.join(CERTS_DIR, 'ca.key')
CA_PEM = os.path.join(CERTS_DIR, 'ca.pem')


def _key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def _write(path, data):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, 'wb') as f:
        f.write(data)


def _name(cn):
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])


def _san_entries(cn):
    """SAN 全量覆盖：localhost/127.0.0.1/::1/主机名/本机全部 IP + cn。
    2026-12-11 教训：原来只签 127.0.0.1，局域网用 IP 访问 https 必撞证书名不匹配。去重。"""
    names, ips = [], []

    def add(v):
        v = str(v or '').strip()
        if not v:
            return
        try:
            ipaddress.ip_address(v)
            if v not in ips:
                ips.append(v)
        except ValueError:
            if v not in names:
                names.append(v)

    add('localhost')
    add('127.0.0.1')
    add('::1')
    try:
        add(socket.gethostname())
    except Exception:
        pass
    try:
        for _fam, _typ, _proto, _canon, sa in socket.getaddrinfo(socket.gethostname(), None):
            add(sa[0])
    except Exception:
        pass
    add(cn)
    return [x509.DNSName(n) for n in names] + [x509.IPAddress(ipaddress.ip_address(i)) for i in ips]


def gen_self_signed(cn, pem_path, key_path, days=3650):
    key = _key()
    cert = (x509.CertificateBuilder()
            .subject_name(_name(cn)).issuer_name(_name(cn))
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(datetime.datetime.utcnow() - datetime.timedelta(days=1))
            .not_valid_after(datetime.datetime.utcnow() + datetime.timedelta(days=days))
            .add_extension(x509.SubjectAlternativeName(_san_entries(cn)), critical=False)
            .sign(key, hashes.SHA256()))
    _write(key_path, key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL, serialization.NoEncryption()))
    _write(pem_path, cert.public_bytes(serialization.Encoding.PEM))


def ensure_ca():
    if os.path.exists(CA_KEY) and os.path.exists(CA_PEM):
        return
    key = _key()
    cert = (x509.CertificateBuilder()
            .subject_name(_name('PortFleet Local CA')).issuer_name(_name('PortFleet Local CA'))
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(datetime.datetime.utcnow() - datetime.timedelta(days=1))
            .not_valid_after(datetime.datetime.utcnow() + datetime.timedelta(days=3650))
            .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
            .sign(key, hashes.SHA256()))
    _write(CA_KEY, key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL, serialization.NoEncryption()))
    _write(CA_PEM, cert.public_bytes(serialization.Encoding.PEM))


def gen_ca_signed(cn, pem_path, key_path, days=3650):
    ensure_ca()
    ca_key = serialization.load_pem_private_key(open(CA_KEY, 'rb').read(), password=None)
    ca_cert = x509.load_pem_x509_certificate(open(CA_PEM, 'rb').read())
    key = _key()
    cert = (x509.CertificateBuilder()
            .subject_name(_name(cn)).issuer_name(ca_cert.subject)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(datetime.datetime.utcnow() - datetime.timedelta(days=1))
            .not_valid_after(datetime.datetime.utcnow() + datetime.timedelta(days=days))
            .add_extension(x509.SubjectAlternativeName(_san_entries(cn)), critical=False)
            .sign(ca_key, hashes.SHA256()))
    _write(key_path, key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL, serialization.NoEncryption()))
    _write(pem_path, cert.public_bytes(serialization.Encoding.PEM))


def ensure_port_cert(entry, server_ip='127.0.0.1'):
    """按 cert_mode 准备端口证书：auto 自签 / file 提供 / ca 签发"""
    listen = entry['listen']
    mode = entry.get('cert_mode', 'auto')
    pem_path = os.path.join(CERTS_DIR, '%d.pem' % listen)
    key_path = os.path.join(CERTS_DIR, '%d.key' % listen)
    if mode == 'file':
        src_pem, src_key = entry.get('cert'), entry.get('key')
        if not (src_pem and src_key and os.path.exists(src_pem) and os.path.exists(src_key)):
            return False, T('cert/key 路径无效', 'cert/key path invalid')
        _write(pem_path, open(src_pem, 'rb').read())
        _write(key_path, open(src_key, 'rb').read())
        return True, 'file'
    if mode == 'ca':
        gen_ca_signed(server_ip, pem_path, key_path)
        return True, 'ca'
    gen_self_signed(server_ip, pem_path, key_path)
    return True, 'auto'


def sync_all_certs():
    with open(CONFIG_PATH, encoding='utf-8') as f:
        cfg = json.load(f)
    results = []
    for e in cfg.get('gateway_ports', []):
        if e.get('scheme') == 'https':
            ok, how = ensure_port_cert(e)
            results.append((e['listen'], ok, how))
    return results


if __name__ == '__main__':
    for listen, ok, how in sync_all_certs():
        print('[cert]', listen, 'OK' if ok else 'FAIL', how)
