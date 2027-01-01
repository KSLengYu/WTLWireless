#!/bin/bash
# <wtl> project: wtlwireless | file: tests/native/run.sh | author: watchthelight </wtl>
# Host test for the channel encoding of the native front end (host clang with UBSan, not the kext flags).
# Writes only to the out/tests/ folder of the build.
set -euo pipefail
cd "$(dirname "$0")"
OUT=../out/tests; [ -d ../../src/native ] && OUT=../../out/tests   # beside the sources, or in tests/native/ of the bundle repo
mkdir -p "$OUT"
clang -std=c11 -O1 -g -Wall -Wextra -Werror -fsanitize=undefined -fno-sanitize-recover=undefined chanspec_test.c -o "$OUT/chanspec_test"
clang -std=c11 -O1 -g -Wall -Wextra -Werror -fsanitize=undefined -fno-sanitize-recover=undefined awdl_data_test.c -o "$OUT/awdl_data_test"
"$OUT/chanspec_test"
"$OUT/awdl_data_test"
if [ -f ../../src/native/WTLWirelessAwdlIf.cpp ]; then
  python3 - ../../src/native/WTLWirelessAwdlIf.cpp "$OUT/awdl_chanseq_test.cpp" <<'PY'
import sys
src = open(sys.argv[1]).read()
def grab(marker):
    i = src.index(marker)
    b = src.index("{", i)
    d = 0
    for j in range(b, len(src)):
        if src[j] == "{": d += 1
        elif src[j] == "}":
            d -= 1
            if d == 0:
                return src[i:j+1]
    raise RuntimeError(marker)
code = f"""#include <cassert>
#include <cstdint>
#include <cstdio>
#include <cstring>
template <typename T> static inline T load(const void *d, size_t o) {{ T v; memcpy(&v, (const uint8_t *)d + o, sizeof(v)); return v; }}
{grab("static void awdlChanOpClass(")}
{grab("static void writeAwdlChanSeq(")}
struct WTLWirelessAwdlIf {{
    uint32_t chan = 6, masterChan = 149;
    uint8_t chanSeqHdr[8] = {{}}, chanSeqEntries[32 * 12] = {{}};
    bool chanSeqValid = false;
    uint8_t pickSocialChannel() const;
    uint32_t resolveAwChannel(uint32_t awSeq, uint32_t *flagsOut) const;
}};
{grab("uint8_t WTLWirelessAwdlIf::pickSocialChannel(")}
{grab("uint32_t WTLWirelessAwdlIf::resolveAwChannel(")}
int main() {{
    const uint32_t chs[16] = {{149,149,149,0,0,0,153,153,6,149,149,0,0,0,153,153}};
    const uint32_t fls[16] = {{0x410,0x410,0x410,0,0,0,0x410,0x410,0x0a,0x410,0x410,0,0,0,0x410,0x410}};
    uint8_t req[0x190] = {{}};
    req[0] = 1; req[5] = 16; req[6] = 1; req[7] = 3; req[9] = 0xff;
    for (int i = 0; i < 16; i++) {{
        uint32_t ver = chs[i] ? 1u : 0u;
        memcpy(req + 12 + i * 12 + 0, &ver, 4);
        memcpy(req + 12 + i * 12 + 4, &chs[i], 4);
        memcpy(req + 12 + i * 12 + 8, &fls[i], 4);
    }}
    WTLWirelessAwdlIf iface;
    memcpy(iface.chanSeqHdr, req + 4, sizeof(iface.chanSeqHdr));
    memcpy(iface.chanSeqEntries, req + 12, 16 * 12u);
    iface.chanSeqValid = true;
    assert(iface.pickSocialChannel() == 149);
    uint8_t tlv[38] = {{}};
    writeAwdlChanSeq(tlv, iface.pickSocialChannel(), iface.chanSeqEntries, iface.chanSeqHdr[1], iface.chanSeqHdr[3]);
    for (int i = 0; i < 16; i++) {{
        uint8_t ec = (uint8_t)chs[i], eo = ec ? (ec <= 14 ? 0x51 : 0x80) : 0x00;
        assert(tlv[6 + i * 2] == ec && tlv[6 + i * 2 + 1] == eo);
        uint32_t gf = 0, gc = iface.resolveAwChannel((uint32_t)i * 4u, &gf);
        assert(gc == chs[i] && gf == fls[i]);
    }}
    printf("ok   awdl_chanseq_test (16 slots)\\n");
    return 0;
}}
"""
open(sys.argv[2], "w").write(code)
PY
  clang++ -std=gnu++17 -O1 -g -Wall -Wextra -Werror -fsanitize=undefined -fno-sanitize-recover=undefined "$OUT/awdl_chanseq_test.cpp" -o "$OUT/awdl_chanseq_test"
  "$OUT/awdl_chanseq_test"
fi
