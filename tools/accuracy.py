# Does ciphound say the same as openssl and ssh-keyscan? docs/accuracy.md has the numbers.
#
#   python3 -I tools/accuracy.py target/release/ciphound                    known servers
#   python3 -I tools/accuracy.py target/release/ciphound --bad              servers made to be bad
#   python3 -I tools/accuracy.py target/release/ciphound NAME[:PORT] ...    yours
#
# It only makes ordinary connections, to the address that ciphound used, and never a login.
#
# It needs OpenSSL 3.5 or later, that has post-quantum, LibreSSL, that still speaks TLS 1.0, RC4 and
# 3DES, and OpenSSH. A Mac has LibreSSL in /usr/bin/openssl. The paths of the first two can be given
# in OPENSSL and LIBRESSL.
#
# Several machines can answer at one address, and not the same way. So a server with a difference is
# asked again, six times at most, until one look has none.
import json, os, re, subprocess, sys
from collections import Counter
from concurrent.futures import ThreadPoolExecutor

LOOKS = 6
OPENSSL = os.environ.get('OPENSSL', '/opt/homebrew/opt/openssl@3/bin/openssl')
LIBRESSL = os.environ.get('LIBRESSL', '/usr/bin/openssl')
ENV = {'PATH': os.environ['PATH'], 'HOME': os.environ['HOME'], 'OPENSSL_CONF': '/dev/null'}

SERVERS = '''github.com gitlab.com www.google.com www.apple.com www.microsoft.com dev.azure.com aws.amazon.com
www.cloudflare.com login.microsoftonline.com www.openssl.org bitbucket.org:22 codeberg.org:22 git.sr.ht:22
ssh.dev.azure.com:22 vs-ssh.visualstudio.com:22 git-codecommit.us-east-1.amazonaws.com:22
git-codecommit.eu-west-1.amazonaws.com:22 git.code.sf.net:22 git.savannah.gnu.org:22 git.launchpad.net:22
aur.archlinux.org:22 gitee.com:22'''.split()
BAD = [f'{name}.badssl.com:443' for name in '''expired wrong.host self-signed untrusted-root sha1-intermediate
rsa8192 ecc384 3des rc4 null dh1024 dh2048 static-rsa mozilla-modern incomplete-chain'''.split()] + [
    f'tls-v1-{n}.badssl.com:101{n}' for n in (0, 1, 2)]

# What a browser offers. Without a list of ciphers, openssl also offers the old Diffie-Hellman.
BROWSER = ['-groups', 'X25519MLKEM768:X25519:P-256:P-384', '-cipher', 'ECDHE+AESGCM:ECDHE+CHACHA20:ECDHE+AES:kRSA+AES']
GROUPS = {'x25519': 'X25519', 'prime256v1': 'P-256', 'secp256r1': 'P-256', 'secp384r1': 'P-384', 'secp521r1': 'P-521'}


def run(*command, wait=25):
    try:
        done = subprocess.run(command, env=ENV, stdin=subprocess.DEVNULL, capture_output=True, timeout=wait)
        return (done.stdout + done.stderr).decode(errors='replace').replace('\r', '')
    except subprocess.TimeoutExpired:
        return 'no answer in time'


ROOTS = re.search(r'"(.*)"', run(OPENSSL, 'version', '-d'))[1] + '/cert.pem'


class Server:
    """What was compared for one look at one server."""

    def __init__(self):
        self.lines, self.count = [], Counter()

    def say(self, what, theirs, ours, of=''):
        """`of` is the name of a certificate: all of them are one kind of check."""
        if isinstance(ours, list) and len(ours) == 1 and not isinstance(theirs, list):
            ours = ours[0]
        is_same = theirs == ours
        self.count[what, 'same' if is_same else 'different'] += 1
        if is_same:
            short = ', '.join(theirs) if isinstance(theirs, list) else str(theirs)
            self.lines.append(f'  same       {what}{of}: {short[:150]}')
        else:
            self.lines.append(f'  DIFFERENT  {what}{of}\n      reference: {theirs}\n      ciphound:  {ours}')

    def tell(self, what, theirs, ours, is_doubt):
        """A doubt of ciphound is not a "no". It is counted apart when the reference says "no", and it
        is a difference when the reference says "yes"."""
        if is_doubt and not theirs:
            self.count[what, 'in doubt'] += 1
            self.lines.append(f'  in doubt   {what}: the reference says no')
        else:
            self.say(what, theirs, "can't tell" if is_doubt else ours)

    def is_bad(self):
        return any(answer == 'different' for _, answer in self.count)


def client(tool, name, address, *options):
    """One connection of s_client: the text, and the suite that was chosen."""
    host, port = name.rsplit(':', 1)
    where = f'[{address}]:{port}' if ':' in address else f'{address}:{port}'
    sni = [] if re.fullmatch(r'[\d.]+', host) else ['-servername', host]
    text = run(tool, 's_client', '-connect', where, *sni, *options)
    suite = re.search(r'Cipher is (\S+)', text)
    suite = suite and suite[1] != '(NONE)' and suite[1]
    return text, suite


def group(text):
    named = re.search(r'Negotiated TLS1.3 group: (\S+)', text) or re.search(
        r'(?:Peer|Server) Temp Key: (?:ECDH, )?(.+?), \d+ bits', text)
    return named and GROUPS.get(named[1], named[1])


def refuses(port, report):
    """Does ciphound itself say that browsers refuse this server? The titles of its fixes do. A title
    about a certificate has other words: "Chrome refuses the P-256 key of its authority"."""
    titles = [fix['title'] for fix in report['fixes'] + report['waits'] if fix['where'] == port['where']]
    return any(re.search(r'\bonly [^;]* (browsers|Chrome and Firefox) refuse (it|them)\b', title) for title in titles)


def tls(port, report, server):
    name, uses, say, day = port['where'], port['uses'], server.say, report['date']
    address = uses[0]['address']
    ask = lambda tool, *options: client(tool, name, address, *options)
    of = lambda role: [u for u in uses if u['role'] == role and u['standing'] == 'chosen']
    chain = ('-showcerts', '-CAfile', ROOTS)
    text, suite = ask(OPENSSL, *chain, *BROWSER)
    refused = not suite
    if not suite:  # An old server: ask again as an old client.
        text, suite = ask(OPENSSL, *chain, '-cipher', 'ALL:@SECLEVEL=0', '-min_protocol', 'TLSv1')
    if not suite:
        text, suite = ask(LIBRESSL, *chain, '-cipher', 'ALL')
    version = re.search(r'Protocol\s*: TLSv(\S+)', text)
    version = version and 'TLS ' + version[1].replace('1', '1.0' if version[1] == '1' else '1', 1)
    # Each side says it alone: what openssl found is never a part of the answer of ciphound.
    if refused or refuses(port, report):
        say('refuses a browser', refused, refuses(port, report))
    if not refused:
        say('version', version, [u['algorithm'] for u in of('protocol')])
        exchange = [u['algorithm'] for u in of('key exchange')]
        # openssl does not say the size of a prime there: "its prime" does.
        say('key exchange', group(text), ['DH'] if ''.join(exchange).startswith('DH-') else exchange)

    # The certificates: the names of the path that openssl checked, then the key and the signature of
    # each one that was sent.
    path = re.findall(r'depth=(\d+) (.*)', text)
    path = {int(depth): re.sub(r'.*(?:CN ?= ?)', '', who) if 'CN' in who else who for depth, who in path}
    ours = {}
    for use in uses:
        if use['certificate'] and use['standing'] == 'chosen':
            one = ours.setdefault(use['certificate']['name'], {})
            if 'with' in use['written'].lower():
                one['signature'] = use['written'].lower()
            else:
                one['key'] = use['algorithm'] if use['algorithm'].startswith('RSA') else use['written']
    if 'Verify return code: 0' in text:
        say('chain of certificates', sorted(path.values()), sorted(ours))
    else:
        certificates = [u['certificate'] for u in uses if u['certificate']]
        is_refused = any(not it['public'] or (it['ends'] or day) < day for it in certificates)
        say('certificate not trusted', True, is_refused)
    sent = re.findall(r'^ *\d+ s:(.*)\n +i:(.*)\n +a:PKEY: (.*?); sigalg: (.*)\n', text, re.M)
    # The last one of the path is the root of the list, when openssl reached one. A server can send the
    # same root signed by an older one: openssl does not use this signature.
    root = path[max(path)] if path and not re.search(r'num=(2|20|21):', text) else None
    for who, by, key, signature in sent:
        is_signed_by_itself = who == by
        who = re.sub(r'.*CN ?= ?', '', who)
        # Sent, and not a part of the chain. openssl says it: a certificate that only ciphound does not
        # see is a difference.
        if who not in path.values():
            continue
        one = ours.get(who, {})
        size = re.search(r'RSA, (\d+)', key)
        key = size and f'RSA-{size[1]}' or re.sub(r'.*\((.*)\)', r'\1', key)
        say('key of a certificate', key, one.get('key'), f', {who}')
        # A root is trusted because it is in the list, and nobody checks its signature.
        if not is_signed_by_itself and who != root:
            say('signature of a certificate', signature.lower(), one.get('signature'), f', {who}')

    # What it still accepts.
    offers = {u['algorithm'] for u in uses if u['role'] in ('protocol', 'key exchange')}
    doubts = {it['what'] for it in port['not_read']}
    tell = lambda what, theirs, ours: server.tell(what, theirs, ours, what in doubts)
    if version == 'TLS 1.3':
        _, quantum = ask(OPENSSL, '-tls1_3', '-groups', 'X25519MLKEM768:SecP256r1MLKEM768:SecP384r1MLKEM1024')
        tell('post-quantum', bool(quantum), any('MLKEM' in it for it in offers))
    _, two = ask(OPENSSL, '-tls1_2', '-cipher', 'ALL:@SECLEVEL=0')
    if not two:
        _, two = ask(LIBRESSL, '-tls1_2', '-cipher', 'ALL')
    tell('TLS 1.2', bool(two), 'TLS 1.2' in offers)
    for option, old in (('-tls1_1', 'TLS 1.1'), ('-tls1', 'TLS 1.0')):
        _, is_open = ask(LIBRESSL, option, '-cipher', 'ALL:!aNULL:!eNULL:!EXPORT')
        tell(old, bool(is_open), old in offers)
    _, weak = ask(LIBRESSL, '-tls1_2', '-cipher', 'aNULL:eNULL:RC4:3DES:DES')
    is_weak = lambda u: u['role'] == 'encryption' and u['state'] == 'weak' or u['algorithm'] == 'anonymous'
    tell('weak ciphers', bool(weak), any(map(is_weak, uses)))
    # What a good first choice hides: the key exchange with the key of the certificate, and the old
    # Diffie-Hellman with the size of its prime.
    for what, ciphers, start in (('RSA key exchange', 'kRSA+AES', 'TLS_RSA_WITH_AES'),
                                 ('old Diffie-Hellman', 'DHE+AES:DHE+CHACHA20', 'TLS_DHE_RSA_WITH_')):
        # An old server answers this question with its own version.
        options = ('-min_protocol', 'TLSv1', '-max_protocol', 'TLSv1.2', '-cipher', ciphers + ':@SECLEVEL=0')
        text, old = ask(OPENSSL, *options)
        ours = sorted({u['algorithm'] for u in uses if u['role'] == 'key exchange' and u['written'].startswith(start)})
        server.tell(what, bool(old), bool(ours), 'old key exchanges' in doubts and not ours)
        prime = re.search(r'Temp Key: DH, (\d+) bits', text)
        if prime and ours:
            say('its prime', f'DH-{prime[1]}', ours)


def ssh(port, _, server):
    host, number = port['where'].rsplit(':', 1)
    uses, say = port['uses'], server.say
    text = run('ssh-keyscan', '-vv', '-T', '10', '-p', number, uses[0]['address'])
    if 'peer server KEXINIT proposal' not in text:
        return say('lists of SSH', text[-200:], 'lists')
    theirs = text.split('peer server KEXINIT proposal')[1]
    read = lambda key: re.search(f'debug2: {key}: (.*)', theirs)[1].split(',')
    # Two marks that are not algorithms.
    names = lambda *keys: {n for key in keys for n in read(key) if n and not n.startswith(('ext-info', 'kex-strict'))}
    ours = lambda *roles: sorted({u['written'] for u in uses if u['role'] in roles})
    say('key exchanges of SSH', sorted(names('KEX algorithms')), ours('key exchange'))
    say('host keys of SSH', sorted(names('host key algorithms')), ours('signature'))
    say('ciphers and hashes of SSH', sorted(names('ciphers ctos', 'ciphers stoc', 'MACs ctos', 'MACs stoc')),
        ours('encryption', 'hash'))
    # ssh-keyscan has its own order: only what is post-quantum has to be the same.
    chosen = re.search(r'kex: algorithm: (\S+)', text)
    if chosen and ('mlkem' in chosen[1] or 'sntrup' in chosen[1]):
        ours = [u['written'] for u in uses if u['role'] == 'key exchange' and u['standing'] == 'chosen']
        say('key exchange that ssh gets', chosen[1], ours)
    if 'kex-strict-s-v00@openssh.com' in read('KEX algorithms'):
        say('Terrapin is repaired', True, not any(u['flaw'] for u in uses))


def look(name):
    server = Server()
    raw = run(CIPHOUND, name, '--json', wait=40)
    try:
        report = json.loads(raw[raw.index('{'):])
        ports = [port for port in report['ports'] if port['uses']]
    except (ValueError, KeyError):
        server.say('an answer', True, raw[:300])
        return server
    for port in ports:
        server.lines.append(f'{port["where"]}  {port["service"]}')
        (tls if port['service'] == 'TLS' else ssh)(port, report, server)
    return server


def compare(name):
    for looks in range(1, LOOKS + 1):
        server = look(name)
        if not server.is_bad():
            break
    return server, looks


def main(names):
    versions = [run(CIPHOUND, '--version'), run(OPENSSL, 'version'), run(LIBRESSL, 'version'), run('ssh', '-V')]
    with ThreadPoolExecutor(4) as pool:
        answers = list(pool.map(compare, names))
    count = Counter()
    for server, _ in answers:
        text = '\n'.join(server.lines)
        # Servers write a part of it.
        print(''.join(c if c.isprintable() or c == '\n' else '?' for c in text) + '\n')
        count += server.count
    print('; '.join(re.split(r' \(|,|\n', it.strip())[0] for it in versions))
    print(f'{len(names)} servers, {sum(looks > 1 for _, looks in answers)} asked more than once\n')
    kinds = list(dict.fromkeys(what for what, _ in count))
    print('| What is compared | Same | In doubt | Different |\n|---|---|---|---|')
    row = lambda what, kinds: f'| {what} | ' + ' | '.join(
        str(sum(count[kind, answer] for kind in kinds)) for answer in ('same', 'in doubt', 'different')) + ' |'
    for kind in kinds:
        print(row(kind, [kind]))
    print(row('**All**', kinds))


if __name__ == '__main__':
    if len(sys.argv) < 2:
        sys.exit('How to run it is at the top of this file.')
    CIPHOUND, names = os.path.abspath(sys.argv[1]), sys.argv[2:]
    main(BAD if names == ['--bad'] else names or SERVERS)
