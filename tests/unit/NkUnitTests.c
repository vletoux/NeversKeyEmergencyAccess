// Unit tests of the common code (NeversKeyEmergencyAccessCore): Base45, the checked writer of
// byte layouts, the codes read out by phone, the big integers, the QR codes
// (encoded, drawn turned as a photo, read back), the Shamir shares (every subset
// of k shares of a split), the parsers of what comes from outside and the ACL
// the acceptor key gets for the EventLog service.
//   x64\Release\NkUnitTests.exe          exit code 0 when every test passes
// The end-to-end tests of the command lines are in tests\Test-Cli.ps1.

#include "nk.h"
#include "card_internal.h"
#include "check_internal.h"
#include <sddl.h>
#include <stdio.h>
#include <math.h>

static int g_failures = 0;
static int g_checks = 0;

#define CHECK(cond, ...) Check((cond), #cond, __VA_ARGS__)

static void Check(_In_ BOOL fOk, _In_z_ PCSTR szExpr, _In_z_ PCSTR szFormat, ...)
{
    g_checks++;
    if (fOk)
    {
        return;
    }
    g_failures++;
    va_list args;
    va_start(args, szFormat);
    printf("FAIL ");
    vprintf(szFormat, args);
    printf("  (%s)\n", szExpr);
    va_end(args);
}

// xorshift: the same pseudo-random sequence on every run
static ULONG64 g_rand = 0x9E3779B97F4A7C15ull;

static DWORD Rand(VOID)
{
    g_rand ^= g_rand << 13;
    g_rand ^= g_rand >> 7;
    g_rand ^= g_rand << 17;
    return (DWORD)(g_rand >> 16);
}

static void RandBytes(_Out_writes_bytes_(cb) BYTE* pb, _In_ DWORD cb)
{
    for (DWORD i = 0; i < cb; i++)
    {
        pb[i] = (BYTE)Rand();
    }
}

/***************************************************************************
 * Base45 (RFC 9285)
 */

static void TestBase45Vector(_In_z_ PCSTR szIn, _In_z_ PCSTR szExpected)
{
    char sz[64];
    BYTE pb[64];
    DWORD cb = 0;
    DWORD cbIn = (DWORD)strlen(szIn);

    CHECK(NkBase45EncodedLength(cbIn) == strlen(szExpected), "Base45 length of \"%s\"", szIn);
    HRESULT hr = NkBase45Encode((const BYTE*)szIn, cbIn, sz, ARRAYSIZE(sz));
    CHECK(SUCCEEDED(hr) && strcmp(sz, szExpected) == 0, "Base45 of \"%s\" is \"%s\", got \"%s\"", szIn, szExpected, sz);
    CHECK(NkBase45Decode(szExpected, (DWORD)strlen(szExpected), pb, sizeof(pb), &cb) && cb == cbIn && memcmp(pb, szIn, cb) == 0,
        "Base45 \"%s\" decodes to \"%s\"", szExpected, szIn);
}

static void TestBase45(VOID)
{
    BYTE pb[300];
    BYTE pbBack[300];
    char sz[500];
    DWORD cb = 0;

    // RFC 9285, section 4.3 and 4.4
    TestBase45Vector("AB", "BB8");
    TestBase45Vector("Hello!!", "%69 VD92EX0");
    TestBase45Vector("base-45", "UJCLQE7W581");
    TestBase45Vector("ietf!", "QED8WEX0");
    TestBase45Vector("", "");

    // RFC 9285, section 4.4: "GGW" is 65536, out of range
    CHECK(!NkBase45Decode("GGW", 3, pb, sizeof(pb), &cb), "Base45 GGW (65536) refused");
    CHECK(NkBase45Decode("FGW", 3, pb, sizeof(pb), &cb) && cb == 2 && pb[0] == 0xFF && pb[1] == 0xFF,
        "Base45 FGW is 65535");
    CHECK(!NkBase45Decode("V5", 2, pb, sizeof(pb), &cb), "Base45 two characters above 255 refused");
    CHECK(!NkBase45Decode("BB8B", 4, pb, sizeof(pb), &cb), "Base45 length 1 modulo 3 refused");
    CHECK(!NkBase45Decode("bb8", 3, pb, sizeof(pb), &cb), "Base45 lower case refused");
    CHECK(!NkBase45Decode("BB\0", 3, pb, sizeof(pb), &cb), "Base45 NUL refused");
    CHECK(!NkBase45Decode("%69 VD92EX0", 11, pb, 6, &cb), "Base45 longer than the buffer refused");
    CHECK(NkBase45Decode("%69 VD92EX0", 11, pb, 7, &cb) && cb == 7, "Base45 exactly the buffer");
    HRESULT hr = NkBase45Encode((const BYTE*)"AB", 2, sz, 3);
    CHECK(hr == HRESULT_FROM_WIN32(ERROR_INSUFFICIENT_BUFFER) && sz[0] == '\0', "Base45 encoding into a buffer too small fails, the string empty");

    for (int round = 0; round < 2000; round++)
    {
        DWORD cbIn = Rand() % 300;
        RandBytes(pb, cbIn);
        hr = NkBase45Encode(pb, cbIn, sz, ARRAYSIZE(sz));
        DWORD cch = (DWORD)strlen(sz);
        BOOL fOk = SUCCEEDED(hr) && cch == NkBase45EncodedLength(cbIn) && NkBase45Decode(sz, cch, pbBack, sizeof(pbBack), &cb) && cb == cbIn &&
            memcmp(pb, pbBack, cb) == 0;
        CHECK(fOk, "Base45 round trip of %lu random bytes", cbIn);
        if (!fOk)
        {
            break;
        }
    }
    // random text: refused or decoded, never past the buffer
    for (int round = 0; round < 2000; round++)
    {
        static const char chars[] = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ $%*+-./:a";
        DWORD cch = Rand() % 40;
        for (DWORD i = 0; i < cch; i++)
        {
            sz[i] = chars[Rand() % (sizeof(chars) - 1)];
        }
        pb[16] = 0xA5;
        if (NkBase45Decode(sz, cch, pb, 16, &cb))
        {
            CHECK(cb <= 16 && cb == (cch / 3) * 2 + ((cch % 3) != 0 ? 1 : 0), "Base45 decoded length of %lu characters", cch);
        }
        CHECK(pb[16] == 0xA5, "Base45 decoding stays in its buffer");
    }
}

/***************************************************************************
 * Codes read out by phone
 */

static void TestCodes(VOID)
{
    WCHAR sz[20];
    WCHAR szSpell[400];

    CHECK(NkNormalizeCode(L"1A2B-3C4D-5E6F-7081", sz) && wcscmp(sz, L"1A2B-3C4D-5E6F-7081") == 0, "code as given");
    CHECK(NkNormalizeCode(L"1a2b 3c4d 5e6f 7o8l", sz) && wcscmp(sz, L"1A2B-3C4D-5E6F-7081") == 0, "code typed loosely: %ls", sz);
    CHECK(NkNormalizeCode(L"  1A2B3C4D5E6F7081  ", sz) && wcscmp(sz, L"1A2B-3C4D-5E6F-7081") == 0, "code without dashes: %ls", sz);
    CHECK(NkNormalizeCode(L"i1L1-0000-0000-0000", sz) && wcscmp(sz, L"1111-0000-0000-0000") == 0, "I and L read as 1: %ls", sz);
    CHECK(!NkNormalizeCode(L"1A2B-3C4D-5E6F", sz) && wcscmp(sz, L"1A2B-3C4D-5E6F") == 0, "a code typed in part: %ls", sz);
    CHECK(!NkNormalizeCode(L"", sz) && sz[0] == L'\0', "an empty code");
    CHECK(NkNormalizeCode(L"1A2B-3C4D-5E6F-7081-9", sz) && wcscmp(sz, L"1A2B-3C4D-5E6F-7081") == 0, "the window keeps 16 digits: %ls", sz);
    CHECK(!NkSameCode(L"1A2B-3C4D-5E6F-7081-9", L"1A2B-3C4D-5E6F-7081"), "a digit typed beyond the 16 is another code");
    CHECK(NkSameCode(L"code 1A2B-3C4D-5E6F-7081.", L"1A2B-3C4D-5E6F-7081") == FALSE, "C, D and E of words typed around count as digits");
    CHECK(!NkNormalizeCode(L"1A2B-3C4D-5E6F-708G", sz), "a letter that is no hexadecimal digit");
    CHECK(NkSameCode(L"1a2b 3c4d 5e6f 7o81", L"1A2B-3C4D-5E6F-7081"), "same code typed loosely");
    CHECK(!NkSameCode(L"1A2B-3C4D-5E6F-7082", L"1A2B-3C4D-5E6F-7081"), "another code");
    CHECK(!NkSameCode(L"1A2B-3C4D-5E6F", L"1A2B-3C4D-5E6F-7081"), "a code typed in part");

    // PIV management key (9B): 48 hexadecimal digits, separators ignored
    {
        BYTE key[NK_PIV_ADMIN_KEY_LEN + 1];
        key[NK_PIV_ADMIN_KEY_LEN] = 0xA5;
        CHECK(NkParseManagementKey(L"010203040506070801020304050607080102030405060708", key) && key[0] == 0x01 && key[7] == 0x08 &&
            key[23] == 0x08, "the default PIV management key");
        CHECK(NkParseManagementKey(L"01:02:03:04:05:06:07:08 01-02-03-04-05-06-07-08 0102030405060708", key), "separators ignored");
        CHECK(NkParseManagementKey(L"aabbccddeeff00112233445566778899AABBCCDDEEFF0011", key) && key[0] == 0xAA && key[23] == 0x11,
            "lower and upper case");
        CHECK(!NkParseManagementKey(L"01020304050607080102030405060708010203040506070", key), "47 digits refused");
        CHECK(!NkParseManagementKey(L"0102030405060708010203040506070801020304050607080", key), "49 digits refused");
        CHECK(!NkParseManagementKey(L"01020304050607080102030405060708010203040506070g", key), "a letter beyond F refused");
        CHECK(!NkParseManagementKey(L"", key), "an empty key refused");
        CHECK(key[NK_PIV_ADMIN_KEY_LEN] == 0xA5, "the key stays in its 24 bytes");
    }

    NkCodeSpelling(L"1A2B-3C4D-5E6F-7A81", szSpell, ARRAYSIZE(szSpell));
    CHECK(wcsstr(szSpell, L"Alfa") != NULL && wcsstr(szSpell, L"Foxtrot") != NULL && wcsstr(szSpell, L"Echo") != NULL,
        "the letters of a code spelt: %ls", szSpell);
    PCWSTR pszFirst = wcsstr(szSpell, L"Alfa");
    CHECK(pszFirst != NULL && wcsstr(pszFirst + 1, L"Alfa") == NULL, "each letter spelt once: %ls", szSpell);
    NkCodeSpelling(L"1234-5678-9012-3456", szSpell, ARRAYSIZE(szSpell));
    CHECK(szSpell[0] == L'\0', "a code of digits only needs no spelling: \"%ls\"", szSpell);
    NkCodeSpelling(L"ABCD-EFAB-CDEF-ABCD", szSpell, 8);
    CHECK(wcslen(szSpell) < 8, "the spelling stays in its buffer");
}

/***************************************************************************
 * AES-256-GCM of the backups: the GCM specification, test case 16
 */

static void Unhex(_In_z_ PCSTR sz, _Out_writes_bytes_(cbMax) BYTE* pb, _In_ DWORD cbMax, _Out_ DWORD* pcb)
{
    DWORD cb = 0;
    for (; sz[0] != '\0' && sz[1] != '\0' && cb < cbMax; sz += 2)
    {
        unsigned int v = 0;
        sscanf_s(sz, "%2x", &v);
        pb[cb++] = (BYTE)v;
    }
    *pcb = cb;
}

static void TestAesGcm(VOID)
{
    BYTE key[32], nonce[16], plain[64], aad[32], cipher[64], tag[16];
    BYTE out[64] = { 0 };
    BYTE tagOut[16] = { 0 };
    DWORD cbKey, cbNonce, cbPlain, cbAad, cbCipher, cbTag;

    Unhex("feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308", key, sizeof(key), &cbKey);
    Unhex("cafebabefacedbaddecaf888", nonce, sizeof(nonce), &cbNonce);
    Unhex("d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72"
          "1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39", plain, sizeof(plain), &cbPlain);
    Unhex("feedfacedeadbeeffeedfacedeadbeefabaddad2", aad, sizeof(aad), &cbAad);
    Unhex("522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa"
          "8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662", cipher, sizeof(cipher), &cbCipher);
    Unhex("76fc6ece0f4e1768cddf8853bb2d551b", tag, sizeof(tag), &cbTag);
    CHECK(cbKey == 32 && cbNonce == 12 && cbPlain == 60 && cbCipher == 60 && cbTag == 16, "test vector parsed");

    HRESULT hr = NkAesGcm(TRUE, key, nonce, aad, cbAad, plain, out, cbPlain, tagOut);
    CHECK(SUCCEEDED(hr) && memcmp(out, cipher, cbCipher) == 0 && memcmp(tagOut, tag, sizeof(tag)) == 0,
        "AES-256-GCM encryption gives the ciphertext and tag of test case 16 (0x%08lX)", hr);
    CopyMemory(tagOut, tag, sizeof(tag));
    hr = NkAesGcm(FALSE, key, nonce, aad, cbAad, cipher, out, cbCipher, tagOut);
    CHECK(SUCCEEDED(hr) && memcmp(out, plain, cbPlain) == 0, "AES-256-GCM decryption of test case 16 (0x%08lX)", hr);

    // any bit of the tag, the data or the ciphertext changed: refused
    int accepted = 0;
    for (int bit = 0; bit < 128; bit++)
    {
        CopyMemory(tagOut, tag, sizeof(tag));
        tagOut[bit / 8] ^= (BYTE)(1 << (bit % 8));
        if (SUCCEEDED(NkAesGcm(FALSE, key, nonce, aad, cbAad, cipher, out, cbCipher, tagOut)))
        {
            accepted++;
        }
    }
    for (DWORD i = 0; i < cbAad; i++)
    {
        aad[i] ^= 0x01;
        CopyMemory(tagOut, tag, sizeof(tag));
        if (SUCCEEDED(NkAesGcm(FALSE, key, nonce, aad, cbAad, cipher, out, cbCipher, tagOut)))
        {
            accepted++;
        }
        aad[i] ^= 0x01;
    }
    for (DWORD i = 0; i < cbCipher; i++)
    {
        cipher[i] ^= 0x80;
        CopyMemory(tagOut, tag, sizeof(tag));
        if (SUCCEEDED(NkAesGcm(FALSE, key, nonce, aad, cbAad, cipher, out, cbCipher, tagOut)))
        {
            accepted++;
        }
        cipher[i] ^= 0x80;
    }
    CHECK(accepted == 0, "%d altered tags, data or ciphertexts accepted", accepted);
}

/***************************************************************************
 * Big integers
 */

static void TestBignum(VOID)
{
    BYTE a[64];
    BYTE b[64];
    BYTE n[128];
    BYTE q[128];
    BYTE expected[128];

    for (int round = 0; round < 500; round++)
    {
        DWORD cbA = 1 + Rand() % 64;
        DWORD cbB = 1 + Rand() % 64;
        RandBytes(a, cbA);
        RandBytes(b, cbB);
        b[0] |= 1;                  // never zero
        NkBigMultiply(a, cbA, b, cbB, n);
        // n / b = a, written over cbA + cbB bytes
        ZeroMemory(expected, sizeof(expected));
        CopyMemory(expected + cbB, a, cbA);
        BOOL fOk = NkBigDivideExact(n, cbA + cbB, b, cbB, q) && memcmp(q, expected, (SIZE_T)cbA + cbB) == 0;
        CHECK(fOk, "(a * b) / b == a, %lu and %lu bytes", cbA, cbB);
        if (!fOk)
        {
            break;
        }
        // a * b + 1 is not a multiple of b (b > 1)
        if (cbB > 1 || b[0] > 1)
        {
            int i = (int)(cbA + cbB) - 1;
            while (i >= 0 && ++n[i] == 0)
            {
                i--;
            }
            CHECK(!NkBigDivideExact(n, cbA + cbB, b, cbB, q), "a * b + 1 is not divisible by b");
        }
    }
    // known values: 0xFFFF * 0xFFFF = 0xFFFE0001
    BYTE ff[2] = { 0xFF, 0xFF };
    NkBigMultiply(ff, 2, ff, 2, n);
    CHECK(n[0] == 0xFF && n[1] == 0xFE && n[2] == 0x00 && n[3] == 0x01, "0xFFFF squared");
}

/***************************************************************************
 * QR codes: encoded, drawn as a photo (turned, grey edges), read back
 */

typedef struct _FOUND {
    char sz[4000];
    DWORD c;
} FOUND;

static BOOL WINAPI OnFound(_In_opt_ PVOID pv, _In_z_ PCSTR szText, _In_reads_(4) const POINT* rgCorners)
{
    FOUND* pFound = (FOUND*)pv;
    UNREFERENCED_PARAMETER(rgCorners);
    if (pFound != NULL)
    {
        strncpy_s(pFound->sz, sizeof(pFound->sz), szText, _TRUNCATE);
        pFound->c++;
    }
    return TRUE;
}

// the code drawn in a white image, turned by degrees around its centre, each
// pixel the mean of 4 x 4 samples (the grey edges of a photo); mirrored when
// asked; g_tilt != 0: the page leans back, its top narrower than its bottom
// (perspective of a photo taken from below, g_tilt = relative change of width
// from the centre to the top)
static double g_tilt = 0;
// g_shade: a shadow across the page, its white falling by that much towards the bottom right
static double g_shade = 0;
// g_letters: lines of letters above the code (6 x 9 pixel outlines), as on the printed page
static int g_letters = 0;

static BYTE* DrawQr(_In_ const BYTE* pbQr, _In_ double module, _In_ double degrees, _In_ BOOL fMirror, _Out_ int* pSize)
{
    int cells = NkQrSize(pbQr);
    double side = ((double)cells + 8) * module;
    int size = (int)(side * (1.5 + 2 * g_tilt)) + 2;
    double centre = size / 2.0;
    double c = cos(degrees * 3.14159265358979 / 180);
    double s = sin(degrees * 3.14159265358979 / 180);

    BYTE* pb = (BYTE*)NkAlloc((SIZE_T)size * size);
    if (pb == NULL)
    {
        return NULL;
    }
    for (int y = 0; y < size; y++)
    {
        for (int x = 0; x < size; x++)
        {
            int black = 0;
            for (int sy = 0; sy < 4; sy++)
            {
                for (int sx = 0; sx < 4; sx++)
                {
                    double px = x + (sx + 0.5) / 4 - centre;
                    double py = y + (sy + 0.5) / 4 - centre;
                    // back to the straight code, in modules from its top left corner
                    double cu = (c * px + s * py) / module;
                    double cv = (-s * px + c * py) / module;
                    if (g_tilt != 0)
                    {
                        // a projective map: rows shrink towards the top, and get closer
                        double w = 1 - g_tilt * cv / (cells / 2.0);
                        if (w < 0.2)
                        {
                            continue;   // beyond the horizon of the page
                        }
                        cu = cu / w;
                        cv = cv / w;
                    }
                    double u = cu + cells / 2.0;
                    double v = cv + cells / 2.0;
                    if (fMirror)
                    {
                        u = cells - u;
                    }
                    if (u >= 0 && v >= 0 && u < cells && v < cells && NkQrModule(pbQr, (int)u, (int)v))
                    {
                        black++;
                    }
                }
            }
            double white = 255 - g_shade * (0.6 * x + 0.4 * y) / size;
            pb[(SIZE_T)y * size + x] = (BYTE)(white - white * black / 16);
        }
    }
    for (int k = 0; k < g_letters; k++)
    {
        int lx = 4 + (k % 100) * 8;
        int ly = 4 + (k / 100) * 13;
        for (int yy = 0; yy < 9 && lx + 6 < size && ly + 9 < size / 6; yy++)
        {
            for (int xx = 0; xx < 6; xx++)
            {
                if ((xx == 0 || yy == 0 || xx == 5 || yy == 8) && (k * 7 + xx * 3 + yy) % 5 != 0)
                {
                    pb[((SIZE_T)ly + yy) * size + lx + xx] = 0;
                }
            }
        }
    }
    *pSize = size;
    return pb;
}

static BOOL ReadDrawn(_In_ const BYTE* pbQr, _In_ double module, _In_ double degrees, _In_ BOOL fMirror, _In_z_ PCSTR szExpected)
{
    FOUND found = { 0 };
    int size = 0;
    BYTE* pb = DrawQr(pbQr, module, degrees, fMirror, &size);
    if (pb == NULL)
    {
        return FALSE;
    }
    HRESULT hr = NkQrDecodeGray(pb, size, size, size, OnFound, &found, NULL);
    NkFree(pb);
    return SUCCEEDED(hr) && found.c == 1 && strcmp(found.sz, szExpected) == 0;
}

static void TestQr(VOID)
{
    static BYTE qr[NK_QR_BUFFER_LEN];
    static char sz[1000];
    static const char alphabet[] = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ $%*+-./:";
    // the lengths of a share (about 80 to 780 characters) and of a root (about 760, RSA 4096 about 1000)
    static const DWORD lengths[] = { 40, 120, 400, 760, 990 };
    static const double angles[] = { 0, 3, 6, 8, 12, 20, 33, 45, -7, -30, 90, 180 };
    static const double modules[] = { 6, 4, 3 };

    for (int l = 0; l < ARRAYSIZE(lengths); l++)
    {
        strcpy_s(sz, sizeof(sz), "NK:");
        for (DWORD i = 3; i < lengths[l]; i++)
        {
            sz[i] = alphabet[Rand() % 45];
        }
        sz[lengths[l]] = '\0';
        CHECK(NkQrEncode(sz, qr), "QR code of %lu characters encoded", lengths[l]);
        int cells = NkQrSize(qr);
        int failed = 0;
        char szFailed[300] = "";
        for (int m = 0; m < ARRAYSIZE(modules); m++)
        {
            for (int a = 0; a < ARRAYSIZE(angles); a++)
            {
                if (!ReadDrawn(qr, modules[m], angles[a], FALSE, sz))
                {
                    char szOne[32];
                    sprintf_s(szOne, sizeof(szOne), " %g deg/%g px", angles[a], modules[m]);
                    strcat_s(szFailed, sizeof(szFailed), szOne);
                    failed++;
                }
            }
        }
        CHECK(failed == 0, "QR code of %lu characters (%d cells) read turned and at 3 to 6 pixels a module, failed:%s", lengths[l], cells,
            szFailed);
        CHECK(ReadDrawn(qr, 5, 10, TRUE, sz), "QR code of %lu characters read in a mirror", lengths[l]);
        // the page photographed at an angle (tilt 0.1 to 0.3: the near edge 1.2 to 1.9 times the far one)
        failed = 0;
        szFailed[0] = '\0';
        static const double tilts[] = { 0.1, 0.15, 0.2, 0.3 };
        static const double tiltAngles[] = { 0, 7, 10, 25, 40, -25 };
        for (int t = 0; t < ARRAYSIZE(tilts); t++)
        {
            for (int a = 0; a < ARRAYSIZE(tiltAngles); a++)
            {
                g_tilt = tilts[t];
                if (!ReadDrawn(qr, 5, tiltAngles[a], FALSE, sz))
                {
                    char szOne[40];
                    sprintf_s(szOne, sizeof(szOne), " tilt %g at %g deg", tilts[t], tiltAngles[a]);
                    strcat_s(szFailed, sizeof(szFailed), szOne);
                    failed++;
                }
                g_tilt = 0;
            }
        }
        CHECK(failed == 0, "QR code of %lu characters (%d cells) read in perspective, failed:%s", lengths[l], cells, szFailed);
        // under lines of text, as the photo of the whole page shows it: quirc numbered
        // 254 regions from the top and lost the finder patterns below the letters
        g_letters = 600;
        CHECK(ReadDrawn(qr, 5, 3, FALSE, sz), "QR code of %lu characters read under 600 letters", lengths[l]);
        g_letters = 0;
        // in the shadow of a hand or of the phone: the white of the page down to 75 in a corner
        g_shade = 180;
        g_tilt = 0.1;
        CHECK(ReadDrawn(qr, 5, 5, FALSE, sz), "QR code of %lu characters read in a shadow", lengths[l]);
        g_shade = 0;
        g_tilt = 0;
    }

    // degenerate frames: tiny, thin, a stride wider than the image; noise or stripes
    {
        static BYTE frame[64 * 80];
        int crashes = 0;
        for (int w = 1; w <= 40; w += 3)
        {
            for (int h = 1; h <= 40; h += 5)
            {
                for (int pattern = 0; pattern < 3; pattern++)
                {
                    int stride = w + (pattern == 2 ? 7 : 0);
                    for (int k = 0; k < stride * h; k++)
                    {
                        frame[k] = (BYTE)(pattern == 0 ? Rand() : ((k / 3) % 2) * 255);
                    }
                    DWORD cFound = 99;
                    if (FAILED(NkQrDecodeGray(frame, w, h, stride, OnFound, NULL, &cFound)) || cFound != 0)
                    {
                        crashes++;
                    }
                }
            }
        }
        CHECK(crashes == 0, "%d degenerate frames not read as empty", crashes);
    }

    // an image without any code, or with a code that is not NeversKey's
    BYTE* pbNoise = (BYTE*)NkAlloc(640 * 480);
    if (pbNoise != NULL)
    {
        FOUND found = { 0 };
        DWORD cFound = 99;
        RandBytes(pbNoise, 640 * 480);
        CHECK(SUCCEEDED(NkQrDecodeGray(pbNoise, 640, 480, 640, OnFound, &found, &cFound)) && cFound == 0 && found.c == 0,
            "no code in noise");
        FillMemory(pbNoise, 640 * 480, 255);
        CHECK(SUCCEEDED(NkQrDecodeGray(pbNoise, 640, 480, 640, OnFound, &found, &cFound)) && cFound == 0, "no code in a white frame");
        NkFree(pbNoise);
    }
    CHECK(NkQrEncode("HTTPS://EXAMPLE.COM/NOT-NEVERSKEY", qr), "foreign QR code encoded");
    {
        FOUND found = { 0 };
        int size = 0;
        BYTE* pb = DrawQr(qr, 5, 0, FALSE, &size);
        DWORD cFound = 99;
        CHECK(pb != NULL && SUCCEEDED(NkQrDecodeGray(pb, size, size, size, OnFound, &found, &cFound)) && cFound == 0,
            "a QR code without the NK: prefix is ignored");
        NkFree(pb);
    }
}

/***************************************************************************
 * Shamir shares: every subset of k of the n shares rebuilds the root
 */

static BOOL SameRoot(_In_ const NK_ROOT* pA, _In_ const NK_ROOT* pB)
{
    return memcmp(pA->Thumbprint, pB->Thumbprint, sizeof(pA->Thumbprint)) == 0;
}

static HRESULT CombineMask(_In_ NK_ROOT* pRoot, _In_ PSTR* rgpsz, _In_ const PCWSTR* rgszPass, _In_ BYTE count, _In_ DWORD mask,
    _Out_ NK_ROOT* pRebuilt)
{
    NK_SHARE_SET set;
    ZeroMemory(pRebuilt, sizeof(*pRebuilt));
    HRESULT hr = NkShareSetInit(&set);
    for (BYTE i = 0; SUCCEEDED(hr) && i < count; i++)
    {
        if (mask & (1u << i))
        {
            hr = NkShareAdd(&set, pRoot, rgpsz[i], rgszPass != NULL ? rgszPass[i] : NULL);
        }
    }
    if (SUCCEEDED(hr))
    {
        hr = NkShareCombine(&set, pRoot, pRebuilt);
    }
    NkShareSetFree(&set);
    return hr;
}

static int PopCount(_In_ DWORD v)
{
    int c = 0;
    for (; v != 0; v &= v - 1)
    {
        c++;
    }
    return c;
}

static void TestShamirSplit(_In_ NK_ROOT* pRoot, _In_ const BYTE* pbPQ, _In_ DWORD cbPrime, _In_ BYTE k, _In_ BYTE n,
    _In_opt_ const PCWSTR* rgszPass)
{
    PSTR rgpsz[NK_SHARE_MAX_COUNT] = { 0 };
    PCWSTR rgszNone[NK_SHARE_MAX_COUNT] = { 0 };
    NK_ROOT rebuilt;
    int bad = 0;
    int tested = 0;

    HRESULT hr = NkShareSplit(pRoot, pbPQ, cbPrime, k, n, rgszPass != NULL ? rgszPass : rgszNone, rgpsz);
    CHECK(SUCCEEDED(hr), "split %u of %u (0x%08lX)", k, n, hr);
    if (FAILED(hr))
    {
        return;
    }
    for (BYTE i = 0; i < n; i++)
    {
        NK_SHARE_INFO info;
        CHECK(NkBackupKind(rgpsz[i]) == NkBackupShare, "share %u of %u is a share", i + 1, n);
        CHECK(SUCCEEDED(NkShareInspect(rgpsz[i], pRoot, &info)) && info.Index == i + 1 && info.Threshold == k && info.Count == n &&
            info.fPassphrase == (rgszPass != NULL), "share %u of %u inspected", i + 1, n);
    }
    // every subset of exactly k shares (all of them up to 2^12 subsets), and a few of k - 1
    for (DWORD mask = 1; mask < (1u << n); mask++)
    {
        int c = PopCount(mask);
        if (c != k && !(c == k - 1 && Rand() % 8 == 0))
        {
            continue;
        }
        if (c == k && n > 12 && Rand() % 64 != 0)
        {
            continue;
        }
        tested++;
        hr = CombineMask(pRoot, rgpsz, rgszPass, n, mask, &rebuilt);
        if (c == k ? (FAILED(hr) || !SameRoot(pRoot, &rebuilt)) : SUCCEEDED(hr))
        {
            if (bad++ == 0)
            {
                printf("     split %u of %u, shares 0x%lX: 0x%08lX\n", k, n, mask, hr);
            }
        }
        NkFreeRoot(&rebuilt);
    }
    CHECK(bad == 0, "split %u of %u: %d of %d subsets wrong (k rebuild the root, k - 1 do not)", k, n, bad, tested);

    // more than k shares: the extra ones are not needed
    {
        NK_SHARE_SET set;
        BOOL fExtra = FALSE;
        hr = NkShareSetInit(&set);
        for (BYTE i = 0; SUCCEEDED(hr) && i < n; i++)
        {
            hr = NkShareAdd(&set, pRoot, rgpsz[i], rgszPass != NULL ? rgszPass[i] : NULL);
            if (i >= k && hr == S_FALSE)
            {
                fExtra = TRUE;
            }
        }
        CHECK(SUCCEEDED(hr) && (n == k || fExtra), "split %u of %u: a share beyond k is not needed (0x%08lX)", k, n, hr);
        NkShareSetFree(&set);
    }
    // the same share twice counts once
    if (k >= 2 && rgpsz[0] != NULL)
    {
        NK_SHARE_SET set;
        hr = NkShareSetInit(&set);
        for (BYTE i = 0; SUCCEEDED(hr) && i < k; i++)
        {
            hr = NkShareAdd(&set, pRoot, rgpsz[0], rgszPass != NULL ? rgszPass[0] : NULL);
        }
        if (SUCCEEDED(hr))
        {
            hr = NkShareCombine(&set, pRoot, &rebuilt);
            NkFreeRoot(&rebuilt);
        }
        CHECK(FAILED(hr), "split %u of %u: the same share %u times does not rebuild the root", k, n, k);
        NkShareSetFree(&set);
    }
    // a character changed in a share: refused
    {
        size_t cch = strlen(rgpsz[1]);
        PSTR psz = (PSTR)NkAlloc(cch + 1);
        if (psz != NULL)
        {
            int accepted = 0;
            for (int round = 0; round < 40; round++)
            {
                memcpy(psz, rgpsz[1], cch + 1);
                size_t at = 3 + Rand() % (cch - 3);
                psz[at] = (psz[at] == 'A') ? 'B' : 'A';
                NK_SHARE_SET set;
                hr = NkShareSetInit(&set);
                if (SUCCEEDED(hr))
                {
                    hr = NkShareAdd(&set, pRoot, psz, rgszPass != NULL ? rgszPass[1] : NULL);
                }
                if (SUCCEEDED(hr) && hr != S_FALSE)
                {
                    accepted++;
                }
                NkShareSetFree(&set);
            }
            CHECK(accepted == 0, "split %u of %u: %d of 40 altered shares accepted", k, n, accepted);
            NkFree(psz);
        }
    }
    if (rgszPass != NULL && rgpsz[0] != NULL)
    {
        NK_SHARE_SET set;
        hr = NkShareSetInit(&set);
        if (SUCCEEDED(hr))
        {
            hr = NkShareAdd(&set, pRoot, rgpsz[0], L"not the passphrase of this share");
        }
        CHECK(FAILED(hr), "split %u of %u: wrong custodian passphrase refused", k, n);
        NkShareSetFree(&set);
    }
    for (BYTE i = 0; i < n; i++)
    {
        NkFree(rgpsz[i]);
    }
}

static void TestParsersRoot(_In_ NK_ROOT* pRoot, _In_ const BYTE* pbPQ, _In_ DWORD cbPrime);

static void TestShamir(VOID)
{
    NK_ROOT root;
    NK_ROOT other;
    PBYTE pbPQ = NULL;
    DWORD cbPrime = 0;
    // one more than the maximum: the split of NK_SHARE_MAX_COUNT + 1 shares must be refused, not overflow
    PSTR rgpsz[NK_SHARE_MAX_COUNT + 1] = { 0 };
    PCWSTR rgszNone[NK_SHARE_MAX_COUNT + 1] = { 0 };

    HRESULT hr = NkCreateRoot(L"Unit Test Root", 2048, 1, &root);
    CHECK(SUCCEEDED(hr), "root created (0x%08lX)", hr);
    if (FAILED(hr))
    {
        return;
    }
    hr = NkExportPrimes(root.hKey, &pbPQ, &cbPrime);
    CHECK(SUCCEEDED(hr) && cbPrime == 128, "primes exported (0x%08lX)", hr);
    if (SUCCEEDED(hr))
    {
        static const PCWSTR passphrases[5] = { L"first custodian passphrase", L"second custodian passphrase",
            L"third custodian passphrase", L"fourth custodian passphrase", L"fifth custodian passphrase" };
        TestShamirSplit(&root, pbPQ, cbPrime, 2, 2, NULL);
        TestShamirSplit(&root, pbPQ, cbPrime, 2, 3, NULL);
        TestShamirSplit(&root, pbPQ, cbPrime, 3, 5, NULL);
        TestShamirSplit(&root, pbPQ, cbPrime, 4, 7, NULL);
        TestShamirSplit(&root, pbPQ, cbPrime, 5, 5, NULL);
        TestShamirSplit(&root, pbPQ, cbPrime, 3, 5, passphrases);
        TestShamirSplit(&root, pbPQ, cbPrime, 8, NK_SHARE_MAX_COUNT, NULL);
        TestParsersRoot(&root, pbPQ, cbPrime);

        CHECK(FAILED(NkShareSplit(&root, pbPQ, cbPrime, 1, 3, rgszNone, rgpsz)), "split: threshold 1 refused");
        CHECK(FAILED(NkShareSplit(&root, pbPQ, cbPrime, 4, 3, rgszNone, rgpsz)), "split: threshold above the count refused");
        CHECK(FAILED(NkShareSplit(&root, pbPQ, cbPrime, 2, NK_SHARE_MAX_COUNT + 1, rgszNone, rgpsz)), "split: more than %u shares refused",
            NK_SHARE_MAX_COUNT);

        // shares of two splits of the same root do not mix
        PSTR rgpszOther[3] = { 0 };
        if (SUCCEEDED(NkShareSplit(&root, pbPQ, cbPrime, 2, 3, rgszNone, rgpsz)) &&
            SUCCEEDED(NkShareSplit(&root, pbPQ, cbPrime, 2, 3, rgszNone, rgpszOther)) && rgpsz[0] != NULL && rgpszOther[1] != NULL)
        {
            NK_SHARE_SET set;
            hr = NkShareSetInit(&set);
            if (SUCCEEDED(hr))
            {
                hr = NkShareAdd(&set, &root, rgpsz[0], NULL);
            }
            if (SUCCEEDED(hr))
            {
                hr = NkShareAdd(&set, &root, rgpszOther[1], NULL);
            }
            CHECK(FAILED(hr), "a share of another split refused");
            NkShareSetFree(&set);

            // a share checked against another root
            if (SUCCEEDED(NkCreateRoot(L"Other Unit Test Root", 2048, 1, &other)))
            {
                NK_SHARE_INFO info;
                CHECK(FAILED(NkShareInspect(rgpsz[0], &other, &info)), "a share of another root refused");
                NkFreeRoot(&other);
            }
        }
        for (int i = 0; i < 3; i++)
        {
            NkFree(rgpsz[i]);
            NkFree(rgpszOther[i]);
        }
        NkSecureFree(pbPQ, 2 * (SIZE_T)cbPrime);
    }
    NkFreeRoot(&root);
}

/***************************************************************************
 * Parsers of what comes from outside (photos, files sent back by a remote
 * workstation): valid inputs altered byte by byte, cut and extended. Nothing
 * may crash or read past its buffers (run NkUnitTests built with
 * /fsanitize=address for the reads), and what the backups authenticate must
 * be refused once altered.
 */

static void Mutate(_Inout_updates_bytes_(cbMax) BYTE* pb, _Inout_ DWORD* pcb, _In_ DWORD cbMax)
{
    switch (Rand() % 6)
    {
    case 0:     // cut
        *pcb = (*pcb > 0) ? Rand() % *pcb : 0;
        break;
    case 1:     // extended
    {
        DWORD cbMore = 1 + Rand() % 16;
        if (*pcb + cbMore <= cbMax)
        {
            RandBytes(pb + *pcb, cbMore);
            *pcb += cbMore;
        }
        break;
    }
    case 2:     // a byte of the header (the lengths and versions are there)
        if (*pcb > 0)
        {
            pb[Rand() % min(*pcb, 48)] = (BYTE)Rand();
        }
        break;
    default:    // one to three bits anywhere
        for (DWORD n = 1 + Rand() % 3; n > 0 && *pcb > 0; n--)
        {
            pb[Rand() % *pcb] ^= (BYTE)(1 << (Rand() % 8));
        }
        break;
    }
}

static HRESULT WriteTemp(_In_z_ PCWSTR szName, _In_reads_bytes_(cb) const void* pv, _In_ DWORD cb, _Out_writes_(MAX_PATH) PWSTR szPath)
{
    WCHAR szDir[MAX_PATH];
    GetTempPathW(ARRAYSIZE(szDir), szDir);
    swprintf_s(szPath, MAX_PATH, L"%snk-unit-%lu-%s", szDir, GetCurrentProcessId(), szName);
    HANDLE h = CreateFileW(szPath, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_TEMPORARY, NULL);
    if (h == INVALID_HANDLE_VALUE)
    {
        return HRESULT_FROM_WIN32(GetLastError());
    }
    DWORD cbWritten = 0;
    BOOL fOk = WriteFile(h, pv, cb, &cbWritten, NULL) && cbWritten == cb;
    CloseHandle(h);
    return fOk ? S_OK : E_FAIL;
}

// "PREFIX" + Base45 of the bytes, in a temporary file
static HRESULT WriteEncoded(_In_z_ PCWSTR szName, _In_z_ PCSTR szPrefix, _In_reads_bytes_(cb) const BYTE* pb, _In_ DWORD cb,
    _Out_writes_(MAX_PATH) PWSTR szPath)
{
    static char sz[4096];
    HRESULT hr = S_OK;

    szPath[0] = L'\0';
    strcpy_s(sz, sizeof(sz), szPrefix);
    hr = NkBase45Encode(pb, cb, sz + strlen(szPrefix), (DWORD)(sizeof(sz) - strlen(szPrefix)));
    if (SUCCEEDED(hr))
    {
        strcat_s(sz, sizeof(sz), "\r\n");
        hr = WriteTemp(szName, sz, (DWORD)strlen(sz), szPath);
    }
    return hr;
}

static void TestParsersRoot(_In_ NK_ROOT* pRoot, _In_ const BYTE* pbPQ, _In_ DWORD cbPrime)
{
    static const PCWSTR szPass = L"fuzz test passphrase";
    static BYTE payload[2048];
    static BYTE altered[2048];
    DWORD cbPayload = 0;
    PSTR pszText = NULL;
    NK_ROOT rebuilt;

    // root QR code: every alteration refused
    HRESULT hr = NkBuildQrText(pRoot, pbPQ, cbPrime, szPass, &pszText);
    CHECK(SUCCEEDED(hr), "root QR text built (0x%08lX)", hr);
    if (FAILED(hr))
    {
        return;
    }
    hr = NkReadQrText(pszText, szPass, pRoot, &rebuilt);
    CHECK(SUCCEEDED(hr) && SameRoot(pRoot, &rebuilt), "root QR text read back (0x%08lX)", hr);
    NkFreeRoot(&rebuilt);
    CHECK(NkBackupKind(pszText) == NkBackupRootQr, "a root QR text is one");
    CHECK(SUCCEEDED(NkDecodeBackupText(pszText, payload, sizeof(payload), &cbPayload)), "root QR text decoded");
    int accepted = 0;
    for (int round = 0; round < 24; round++)
    {
        DWORD cb = cbPayload;
        CopyMemory(altered, payload, cb);
        Mutate(altered, &cb, sizeof(altered));
        if (cb == cbPayload && memcmp(altered, payload, cb) == 0)
        {
            continue;
        }
        PSTR pszAltered = NULL;
        if (SUCCEEDED(NkEncodeBackupText(altered, cb, &pszAltered)))
        {
            hr = NkReadQrText(pszAltered, szPass, NULL, &rebuilt);
            if (SUCCEEDED(hr))
            {
                accepted++;
            }
            NkFreeRoot(&rebuilt);
            NkFree(pszAltered);
        }
    }
    CHECK(accepted == 0, "%d altered root QR texts accepted", accepted);
    NkFree(pszText);

    // shares: the header read without passphrase stays in its bounds
    PSTR rgpsz[3] = { 0 };
    PCWSTR rgszNone[3] = { 0 };
    hr = NkShareSplit(pRoot, pbPQ, cbPrime, 2, 3, rgszNone, rgpsz);
    if (SUCCEEDED(hr) && rgpsz[0] != NULL && SUCCEEDED(NkDecodeBackupText(rgpsz[0], payload, sizeof(payload), &cbPayload)))
    {
        int outOfBounds = 0;
        accepted = 0;
        for (int round = 0; round < 3000; round++)
        {
            NK_SHARE_INFO info;
            DWORD cb = cbPayload;
            CopyMemory(altered, payload, cb);
            Mutate(altered, &cb, sizeof(altered));
            PSTR pszAltered = NULL;
            if (FAILED(NkEncodeBackupText(altered, cb, &pszAltered)))
            {
                continue;
            }
            if (SUCCEEDED(NkShareInspect(pszAltered, NULL, &info)) &&
                (info.Threshold < 2 || info.Count < info.Threshold || info.Count > NK_SHARE_MAX_COUNT || info.Index < 1 || info.Index > info.Count))
            {
                outOfBounds++;
            }
            // decrypted (key derivation): a few only
            if (round % 150 == 0 && (cb != cbPayload || memcmp(altered, payload, cb) != 0))
            {
                NK_SHARE_SET set;
                if (SUCCEEDED(NkShareSetInit(&set)))
                {
                    hr = NkShareAdd(&set, NULL, pszAltered, NULL);
                    if (SUCCEEDED(hr))
                    {
                        accepted++;
                    }
                    NkShareSetFree(&set);
                }
            }
            NkFree(pszAltered);
        }
        CHECK(outOfBounds == 0, "%d altered shares inspected with an index, threshold or count out of bounds", outOfBounds);
        CHECK(accepted == 0, "%d altered shares accepted", accepted);
    }
    for (int i = 0; i < 3; i++)
    {
        NkFree(rgpsz[i]);
    }
}

static void TestParsers(VOID)
{
    static BYTE pb[1024];
    WCHAR szPath[MAX_PATH];
    NK_KEY_REQUEST keyRequest;
    NK_REQUEST request;
    NK_ROOT_PARAMS params;
    DWORD cbUsed = 0;

    // root parameters: random bytes, never more used than given
    int overrun = 0;
    for (int round = 0; round < 20000; round++)
    {
        DWORD cb = Rand() % 300;
        RandBytes(pb, cb);
        if (cb > 32 && Rand() % 2)
        {
            pb[32] = (BYTE)(Rand() % (cb - 32));       // a name that fits, more often
            for (DWORD i = 33; i < 33 + (DWORD)pb[32]; i++)
            {
                pb[i] = (BYTE)('A' + Rand() % 26);
            }
        }
        if (NkDecodeRootParams(pb, cb, Rand() % 2, &params, &cbUsed) && (cbUsed > cb || params.szName[0] == L'\0'))
        {
            overrun++;
        }
    }
    CHECK(overrun == 0, "%d root parameters decoded past their bytes or without a name", overrun);
    {
        NK_ROOT_PARAMS in = { 0 };
        BYTE enc[NK_ROOT_PARAMS_MAX];
        wcscpy_s(in.szName, ARRAYSIZE(in.szName), L"Contoso R\x00E9scue Root \x2192 \x6F22\x5B57");
        RandBytes(in.Serial, sizeof(in.Serial));
        in.NotBefore.dwLowDateTime = 1;
        in.NotAfter.dwHighDateTime = 2;
        in.Profile = NK_ROOT_PROFILE_MARKED;
        in.TemplateMajor = 3;
        in.TemplateMinor = 7;
        DWORD cb = NkEncodeRootParams(&in, enc);
        CHECK(cb != 0 && NkDecodeRootParams(enc, cb, TRUE, &params, &cbUsed) && cbUsed == cb && wcscmp(params.szName, in.szName) == 0 &&
            params.TemplateMinor == 7 && memcmp(params.Serial, in.Serial, sizeof(in.Serial)) == 0, "root parameters round trip (UTF-8 name)");
        for (DWORD cut = 0; cut < cb; cut++)
        {
            if (NkDecodeRootParams(enc, cut, TRUE, &params, &cbUsed))
            {
                CHECK(FALSE, "root parameters cut to %lu of %lu bytes refused", cut, cb);
                break;
            }
        }
    }

    // key request of a TPM or PIV key (sent by a workstation to the vault)
    BYTE valid[2 + 2 + 16 + 1 + 3 + 2 + 256];
    DWORD cbValid = 0;
    valid[cbValid++] = 'N';
    valid[cbValid++] = 'K';
    valid[cbValid++] = 1;                   // version
    valid[cbValid++] = (BYTE)NkTokenTpm;
    RandBytes(valid + cbValid, 16);
    cbValid += 16;
    valid[cbValid++] = 3;
    valid[cbValid++] = 0x01;
    valid[cbValid++] = 0x00;
    valid[cbValid++] = 0x01;
    valid[cbValid++] = 0x00;                // 256 bytes, little-endian
    valid[cbValid++] = 0x01;
    RandBytes(valid + cbValid, 256);
    valid[cbValid] |= 0x80;
    cbValid += 256;
    CHECK(SUCCEEDED(WriteEncoded(L"key.nkreq", NK_KEY_REQUEST_PREFIX, valid, cbValid, szPath)) &&
        SUCCEEDED(NkReadKeyRequest(szPath, &keyRequest)) && keyRequest.cbModulus == 256 && keyRequest.cbExponent == 3 &&
        keyRequest.Kind == NkTokenTpm && wcslen(keyRequest.szCode) == 19, "a key request is read");
    overrun = 0;
    for (int round = 0; round < 3000; round++)
    {
        DWORD cb = cbValid;
        CopyMemory(pb, valid, cb);
        Mutate(pb, &cb, sizeof(pb));
        if (SUCCEEDED(WriteEncoded(L"key.nkreq", NK_KEY_REQUEST_PREFIX, pb, cb, szPath)) && SUCCEEDED(NkReadKeyRequest(szPath, &keyRequest)) &&
            (keyRequest.cbExponent < 1 || keyRequest.cbExponent > sizeof(keyRequest.Exponent) || keyRequest.cbModulus < 256 ||
                keyRequest.cbModulus > sizeof(keyRequest.Modulus) || (keyRequest.Kind != NkTokenTpm && keyRequest.Kind != NkTokenPiv)))
        {
            overrun++;
        }
    }

    // card request of a remote workstation, and text files that are no request
    static const char* texts[] = { "", "\xEF\xBB\xBF", " \r\n\t ", "NKREQ:", "NKKEY:", "NKREQ:A", "NKKEY:%%%", "NK:", "\xEF\xBB\xBFNKREQ:00",
        "NKREQ:" "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000" };
    for (int i = 0; i < ARRAYSIZE(texts); i++)
    {
        CHECK(SUCCEEDED(WriteTemp(L"text.nkreq", texts[i], (DWORD)strlen(texts[i]), szPath)) && FAILED(NkReadRequest(szPath, &request)) &&
            FAILED(NkReadKeyRequest(szPath, &keyRequest)), "text %d is no request", i);
    }
    for (int round = 0; round < 2000; round++)
    {
        DWORD cb = 80 + Rand() % 40;
        RandBytes(pb, cb);
        pb[0] = 'N';
        pb[1] = 'R';
        // a request read has a whole code: never one taken from beyond the data
        if (SUCCEEDED(WriteEncoded(L"card.nkreq", "NKREQ:", pb, cb, szPath)) && SUCCEEDED(NkReadRequest(szPath, &request)) &&
            wcslen(request.szCode) != 19)
        {
            overrun++;
        }
        DWORD cch = Rand() % 200;
        RandBytes(pb, cch);
        if (SUCCEEDED(WriteTemp(L"bytes.nkreq", pb, cch, szPath)))
        {
            if (SUCCEEDED(NkReadRequest(szPath, &request)) && wcslen(request.szCode) != 19)
            {
                overrun++;
            }
            if (SUCCEEDED(NkReadKeyRequest(szPath, &keyRequest)) && wcslen(keyRequest.szCode) != 19)
            {
                overrun++;
            }
        }
    }
    CHECK(overrun == 0, "%d altered or random requests read with lengths out of bounds", overrun);
    DeleteFileW(szPath);
    WriteTemp(L"key.nkreq", "", 0, szPath);
    DeleteFileW(szPath);
    WriteTemp(L"card.nkreq", "", 0, szPath);
    DeleteFileW(szPath);
    WriteTemp(L"text.nkreq", "", 0, szPath);
    DeleteFileW(szPath);

    // backup texts and kinds: random text after "NK:"
    for (int round = 0; round < 5000; round++)
    {
        static const char chars[] = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ $%*+-./:\r\n\t";
        static char sz[600];
        DWORD cch = Rand() % 590;
        strcpy_s(sz, sizeof(sz), (Rand() % 4) ? "NK:" : "");
        size_t start = strlen(sz);
        for (DWORD i = 0; i < cch; i++)
        {
            sz[start + i] = chars[Rand() % (sizeof(chars) - 1)];
        }
        sz[start + cch] = '\0';
        DWORD cb = 0;
        NK_SHARE_INFO info = { 0 };
        NkBackupKind(sz);
        // random text: decoded or refused as malformed, never beyond the buffer; a share inspected stays within the share bounds
        HRESULT hrDecode = NkDecodeBackupText(sz, pb, 64, &cb);
        HRESULT hrInspect = NkShareInspect(sz, NULL, &info);
        CHECK((hrDecode == S_OK || hrDecode == NK_E_BAD_FORMAT) && cb <= 64 && (FAILED(hrInspect) || info.Count <= NK_SHARE_MAX_COUNT),
            "random backup text decoded within its buffer or refused, share inspected within its bounds");
    }
}

/***************************************************************************
 * Checked writer of byte layouts (buffer.c)
 */

static void TestWriterLengths(VOID)
{
    static const struct {
        DWORD cb;
        BYTE rgb[5];
        DWORD cbLength;
    } lengths[] = {
        { 0, { 0x00 }, 1 },
        { 0x7F, { 0x7F }, 1 },
        { 0x80, { 0x81, 0x80 }, 2 },
        { 0xFF, { 0x81, 0xFF }, 2 },
        { 0x100, { 0x82, 0x01, 0x00 }, 3 },
        { 0xFFFF, { 0x82, 0xFF, 0xFF }, 3 },
        { 0x10000, { 0x83, 0x01, 0x00, 0x00 }, 4 },
        { 0x1000000, { 0x84, 0x01, 0x00, 0x00, 0x00 }, 5 },
    };
    BYTE rgb[8];
    NK_WRITER writer;
    DWORD cb = 0;

    for (int i = 0; i < ARRAYSIZE(lengths); i++)
    {
        NkWriterInit(&writer, rgb, lengths[i].cbLength, L"unit test length");
        NkWriterPutLength(&writer, lengths[i].cb);
        HRESULT hr = NkWriterEnd(&writer);
        CHECK(SUCCEEDED(hr) && NkTlvLengthSize(lengths[i].cb) == lengths[i].cbLength && memcmp(rgb, lengths[i].rgb, lengths[i].cbLength) == 0 &&
            SUCCEEDED(NkTlvSize(lengths[i].cb, &cb)) && cb == 1 + lengths[i].cbLength + lengths[i].cb, "DER length %lu", lengths[i].cb);
    }
    CHECK(FAILED(NkTlvSize(0xFFFFFFFA, &cb)) && cb == 0 && SUCCEEDED(NkTlvSize(0xFFFFFFF9, &cb)) && cb == 0xFFFFFFFF,
        "a TLV size past a DWORD refused");
    CHECK(FAILED(NkSizeAdd(0xFFFFFFFF, 1, &cb)) && cb == 0 && SUCCEEDED(NkSizeAdd(0xFFFFFFFE, 1, &cb)) && cb == 0xFFFFFFFF,
        "a size addition past a DWORD refused");
}

static void TestWriter(VOID)
{
    static const BYTE rgbData[] = { 0xAA, 0xBB, 0xCC };
    static const BYTE rgbExpected[] = { 0x30, 0x06, 0x01, 0x02, 0x03, 0xAA, 0xBB, 0xCC };
    BYTE rgb[sizeof(rgbExpected)];
    BYTE rgbGuard[40];
    NK_WRITER writer;
    PBYTE pb = NULL;
    HRESULT hr = S_OK;
    int overrun = 0;

    TestWriterLengths();

    // a layout that fills its buffer exactly
    NkWriterInit(&writer, rgb, sizeof(rgb), L"unit test layout");
    NkWriterPutHeader(&writer, 0x30, 6);
    NkWriterPutByte(&writer, 0x01);
    hr = NkWriterReserve(&writer, 2, &pb);
    if (SUCCEEDED(hr))
    {
        pb[0] = 0x02;
        pb[1] = 0x03;
    }
    NkWriterPut(&writer, rgbData, sizeof(rgbData));
    CHECK(SUCCEEDED(hr) && SUCCEEDED(NkWriterEnd(&writer)) && memcmp(rgb, rgbExpected, sizeof(rgb)) == 0, "a layout written in place");

    // a put past the end: recorded, nothing written beyond, the following puts ignored
    FillMemory(rgbGuard, sizeof(rgbGuard), 0xA5);
    NkWriterInit(&writer, rgbGuard, 4, L"unit test overflow");
    NkWriterPut(&writer, rgbData, sizeof(rgbData));
    NkWriterPut(&writer, rgbData, sizeof(rgbData));
    NkWriterPutByte(&writer, 0x01);
    hr = NkWriterReserve(&writer, 1, &pb);
    CHECK(hr == HRESULT_FROM_WIN32(ERROR_INSUFFICIENT_BUFFER) && pb == NULL && writer.cb == sizeof(rgbData) && rgbGuard[3] == 0xA5 &&
        rgbGuard[4] == 0xA5 && NkWriterEnd(&writer) == HRESULT_FROM_WIN32(ERROR_INSUFFICIENT_BUFFER), "a put past the end refused, once");

    // a layout shorter than its buffer: its size was computed wrong
    NkWriterInit(&writer, rgb, sizeof(rgb), L"unit test short layout");
    NkWriterPutByte(&writer, 0x01);
    CHECK(NkWriterEnd(&writer) == E_UNEXPECTED, "a layout shorter than its buffer refused");

    // random puts never write past the end
    for (int round = 0; round < 2000; round++)
    {
        DWORD cbMax = Rand() % 24;
        FillMemory(rgbGuard, sizeof(rgbGuard), 0xA5);
        NkWriterInit(&writer, rgbGuard, cbMax, L"unit test random layout");
        for (int i = 0; i < 6; i++)
        {
            switch (Rand() % 4)
            {
            case 0:
                NkWriterPut(&writer, rgbData, Rand() % (sizeof(rgbData) + 1));
                break;
            case 1:
                NkWriterPutByte(&writer, (BYTE)Rand());
                break;
            case 2:
                NkWriterPutHeader(&writer, (BYTE)Rand(), Rand() >> (Rand() % 32));
                break;
            default:
                if (SUCCEEDED(NkWriterReserve(&writer, Rand() % 8, &pb)) && (pb < rgbGuard || pb > rgbGuard + cbMax))
                {
                    overrun++;
                }
                break;
            }
        }
        for (DWORD i = cbMax; i < sizeof(rgbGuard); i++)
        {
            if (rgbGuard[i] != 0xA5)
            {
                overrun++;
                break;
            }
        }
        if (writer.cb > cbMax)
        {
            overrun++;
        }
    }
    CHECK(overrun == 0, "%d random layouts written past their buffer", overrun);
}

// --- the acceptor key read by the EventLog service ------------------------------------

// the security descriptor of an SDDL string (LocalFree)
static PSECURITY_DESCRIPTOR SdFromSddl(_In_z_ PCWSTR szSddl)
{
    PSECURITY_DESCRIPTOR pSd = NULL;
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(szSddl, SDDL_REVISION_1, &pSd, NULL))
    {
        pSd = NULL;
    }
    return pSd;
}

static BOOL SdIsProtected(_In_ PSECURITY_DESCRIPTOR pSd)
{
    SECURITY_DESCRIPTOR_CONTROL control = 0;
    DWORD dwRevision = 0;
    return GetSecurityDescriptorControl(pSd, &control, &dwRevision) && (control & SE_DACL_PROTECTED) != 0;
}

// the access mask of the allowed ACE of pSid (0 if none); *pcAces: the ACEs of the DACL
static ACCESS_MASK SdAllowedMask(_In_ PSECURITY_DESCRIPTOR pSd, _In_ PSID pSid, _Out_ DWORD* pcAces, _Out_ BYTE* pbFlags)
{
    PACL pDacl = NULL;
    BOOL fPresent = FALSE;
    BOOL fDefaulted = FALSE;
    ACCESS_MASK mask = 0;

    *pcAces = 0;
    *pbFlags = 0;
    if (!GetSecurityDescriptorDacl(pSd, &fPresent, &pDacl, &fDefaulted) || !fPresent || pDacl == NULL)
    {
        return 0;
    }
    *pcAces = pDacl->AceCount;
    for (DWORD i = 0; i < pDacl->AceCount; i++)
    {
        ACCESS_ALLOWED_ACE* pAce = NULL;
        if (GetAce(pDacl, i, (LPVOID*)&pAce) && pAce->Header.AceType == ACCESS_ALLOWED_ACE_TYPE && EqualSid(pSid, (PSID)&pAce->SidStart))
        {
            mask |= pAce->Mask;
            *pbFlags |= pAce->Header.AceFlags;
        }
    }
    return mask;
}

static void TestKeyAcl(VOID)
{
    // NT SERVICE\EventLog: a service SID is derived from the service name alone
    static const WCHAR szEventLog[] = L"S-1-5-80-880578595-1860270145-482643319-2788375705-1540778122";
    // the acceptor key as the software KSP creates it: protected, SYSTEM and Administrators
    static const WCHAR szKey[] = L"D:P(A;;FA;;;SY)(A;;FA;;;BA)";
    PSID pSid = NULL;
    PSID pSystem = NULL;
    PSECURITY_DESCRIPTOR pSd = NULL;
    PSECURITY_DESCRIPTOR pSdNew = NULL;
    PSECURITY_DESCRIPTOR pSdAgain = NULL;
    DWORD cbSdNew = 0;
    DWORD cbSdAgain = 0;
    DWORD cAces = 0;
    BYTE bFlags = 0;
    HRESULT hr = S_OK;

    CHECK(ConvertStringSidToSidW(szEventLog, &pSid) && ConvertStringSidToSidW(L"S-1-5-18", &pSystem), "test SIDs");
    pSd = SdFromSddl(szKey);
    CHECK(pSd != NULL, "SDDL %ls", szKey);
    if (pSid == NULL || pSystem == NULL || pSd == NULL)
    {
        goto Cleanup;
    }

    // the key after setup: read for EventLog, nothing else changed
    hr = NkSdWithReadAccess(pSd, pSid, &pSdNew, &cbSdNew);
    CHECK(SUCCEEDED(hr) && pSdNew != NULL && cbSdNew > 0, "read access added: 0x%08X", (DWORD)hr);
    if (pSdNew != NULL)
    {
        CHECK(IsValidSecurityDescriptor(pSdNew) && GetSecurityDescriptorLength(pSdNew) == cbSdNew, "self-relative descriptor of %lu bytes",
            cbSdNew);
        CHECK(SdIsProtected(pSdNew), "the DACL stays protected: no entry inherited from the Keys folder (Everyone read)");
        ACCESS_MASK mask = SdAllowedMask(pSdNew, pSid, &cAces, &bFlags);
        CHECK(mask == FILE_GENERIC_READ, "EventLog reads, and only reads: 0x%08lX", mask);
        CHECK(bFlags == 0, "EventLog entry neither inherited nor inheritable: flags 0x%02X", bFlags);
        CHECK(cAces == 3, "SYSTEM, Administrators, EventLog: %lu entries", cAces);
        mask = SdAllowedMask(pSdNew, pSystem, &cAces, &bFlags);
        CHECK(mask == FILE_ALL_ACCESS, "SYSTEM keeps full control: 0x%08lX", mask);

        // a second setup changes nothing
        hr = NkSdWithReadAccess(pSdNew, pSid, &pSdAgain, &cbSdAgain);
        CHECK(SUCCEEDED(hr) && pSdAgain == NULL && cbSdAgain == 0, "second setup: nothing to change");
        NkFree(pSdAgain);
        pSdAgain = NULL;
    }
    NkFree(pSdNew);
    pSdNew = NULL;
    (VOID)LocalFree(pSd);
    pSd = NULL;

    // an entry that only children inherit does not let the key be read
    pSd = SdFromSddl(L"D:P(A;IO;FR;;;S-1-5-80-880578595-1860270145-482643319-2788375705-1540778122)(A;;FA;;;SY)");
    hr = pSd != NULL ? NkSdWithReadAccess(pSd, pSid, &pSdNew, &cbSdNew) : E_FAIL;
    CHECK(SUCCEEDED(hr) && pSdNew != NULL, "inherit-only entry: read access added");
    NkFree(pSdNew);
    pSdNew = NULL;
    (VOID)LocalFree(pSd);
    pSd = NULL;

    // a DACL that was not protected is not made protected
    pSd = SdFromSddl(L"D:(A;;FA;;;SY)");
    hr = pSd != NULL ? NkSdWithReadAccess(pSd, pSid, &pSdNew, &cbSdNew) : E_FAIL;
    CHECK(SUCCEEDED(hr) && pSdNew != NULL && !SdIsProtected(pSdNew), "unprotected DACL left unprotected");
    NkFree(pSdNew);
    pSdNew = NULL;
    (VOID)LocalFree(pSd);
    pSd = NULL;

    // no DACL: everyone reads already
    pSd = SdFromSddl(L"D:NO_ACCESS_CONTROL");
    hr = pSd != NULL ? NkSdWithReadAccess(pSd, pSid, &pSdNew, &cbSdNew) : E_FAIL;
    CHECK(SUCCEEDED(hr) && pSdNew == NULL, "NULL DACL: nothing to change");
    NkFree(pSdNew);
    pSdNew = NULL;

Cleanup:
    if (pSd != NULL)
    {
        (VOID)LocalFree(pSd);
    }
    if (pSid != NULL)
    {
        (VOID)LocalFree(pSid);
    }
    if (pSystem != NULL)
    {
        (VOID)LocalFree(pSystem);
    }
}

int wmain(VOID)
{
    struct {
        PCSTR szName;
        void (*pfn)(VOID);
    } tests[] = {
        { "Base45", TestBase45 },
        { "checked writer of byte layouts", TestWriter },
        { "codes read out by phone", TestCodes },
        { "AES-256-GCM", TestAesGcm },
        { "big integers", TestBignum },
        { "QR codes", TestQr },
        { "Shamir shares, altered backups and shares", TestShamir },
        { "parsers of requests, root parameters, backup texts", TestParsers },
        { "ACL of the acceptor key (remote Event Viewer)", TestKeyAcl },
    };

    setvbuf(stdout, NULL, _IONBF, 0);
    for (int i = 0; i < ARRAYSIZE(tests); i++)
    {
        int before = g_failures;
        ULONGLONG start = GetTickCount64();
        tests[i].pfn();
        printf("%s %s (%llu ms)\n", g_failures == before ? "PASS" : "FAIL", tests[i].szName, GetTickCount64() - start);
    }
    printf("%d checks, %d failed\n", g_checks, g_failures);
    return g_failures == 0 ? 0 : 1;
}
