// Exact division of big-endian unsigned integers, used to rebuild the second RSA
// prime (q = n / p) from a backup that only holds p, and the product that rebuilds
// the modulus from both primes. Bit by bit long division: slow but trivial, and
// only run once per ceremony on an offline machine.

#include "nk.h"

#define NK_BIG_LIMBS 260    // 8320 bits, above any supported modulus

static VOID BigFromBytes(_In_reads_bytes_(cb) const BYTE* pb, _In_range_(0, (NK_BIG_LIMBS - 1) * 4) DWORD cb,
    _Out_writes_all_(NK_BIG_LIMBS) DWORD* rgdwLimbs)
{
    ZeroMemory(rgdwLimbs, NK_BIG_LIMBS * sizeof(DWORD));
    for (DWORD i = 0; i < cb; i++)
    {
        rgdwLimbs[i / 4] |= ((DWORD)pb[cb - 1 - i]) << (8 * (i % 4));
    }
}

static int BigCompare(_In_reads_(cLimbs) const DWORD* rgdwA, _In_reads_(cLimbs) const DWORD* rgdwB, _In_ DWORD cLimbs)
{
    int iResult = 0;
    for (DWORD i = cLimbs; i > 0 && iResult == 0; i--)
    {
        if (rgdwA[i - 1] > rgdwB[i - 1])
        {
            iResult = 1;
        }
        else if (rgdwA[i - 1] < rgdwB[i - 1])
        {
            iResult = -1;
        }
    }
    return iResult;
}

static VOID BigSubtract(_Inout_updates_(cLimbs) DWORD* rgdwA, _In_reads_(cLimbs) const DWORD* rgdwB, _In_ DWORD cLimbs)
{
    DWORD64 dwBorrow = 0;
    for (DWORD i = 0; i < cLimbs; i++)
    {
        DWORD64 dwDiff = (DWORD64)rgdwA[i] - rgdwB[i] - dwBorrow;
        rgdwA[i] = (DWORD)dwDiff;
        dwBorrow = (dwDiff >> 63) & 1;
    }
}

static VOID BigShiftLeftOne(_Inout_updates_(cLimbs) DWORD* rgdwA, _In_ DWORD cLimbs, _In_ DWORD dwBit)
{
    DWORD dwCarry = dwBit;
    for (DWORD i = 0; i < cLimbs; i++)
    {
        DWORD dwNext = rgdwA[i] >> 31;
        rgdwA[i] = (rgdwA[i] << 1) | dwCarry;
        dwCarry = dwNext;
    }
}

static BOOL BigIsZero(_In_reads_(cLimbs) const DWORD* rgdwA, _In_ DWORD cLimbs)
{
    DWORD dwAll = 0;
    for (DWORD i = 0; i < cLimbs; i++)
    {
        dwAll |= rgdwA[i];
    }
    return dwAll == 0;
}

_Must_inspect_result_ _Success_(return != FALSE)
BOOL NkBigDivideExact(_In_reads_bytes_(cbN) const BYTE* pbN, _In_ DWORD cbN, _In_reads_bytes_(cbD) const BYTE* pbD, _In_ DWORD cbD,
    _Out_writes_bytes_all_(cbN) BYTE* pbQ)
{
    DWORD rgdwDivisor[NK_BIG_LIMBS];
    DWORD rgdwRemainder[NK_BIG_LIMBS];
    BOOL fExact = FALSE;

    ZeroMemory(pbQ, cbN);
    ZeroMemory(rgdwDivisor, sizeof(rgdwDivisor));
    ZeroMemory(rgdwRemainder, sizeof(rgdwRemainder));
    if (cbN == 0 || cbD == 0 || cbN > (NK_BIG_LIMBS - 1) * 4 || cbD > (NK_BIG_LIMBS - 1) * 4)
    {
        NK_TRACE_HR(E_INVALIDARG, L"NkBigDivideExact(%lu bytes by %lu bytes)", cbN, cbD);
        goto Cleanup;
    }
    BigFromBytes(pbD, cbD, rgdwDivisor);
    if (BigIsZero(rgdwDivisor, NK_BIG_LIMBS))
    {
        NK_TRACE_HR(E_INVALIDARG, L"NkBigDivideExact: division by zero");
        goto Cleanup;
    }
    for (DWORD i = 0; i < cbN * 8; i++)
    {
        DWORD dwBit = (pbN[i / 8] >> (7 - (i % 8))) & 1;
        BigShiftLeftOne(rgdwRemainder, NK_BIG_LIMBS, dwBit);
        if (BigCompare(rgdwRemainder, rgdwDivisor, NK_BIG_LIMBS) >= 0)
        {
            BigSubtract(rgdwRemainder, rgdwDivisor, NK_BIG_LIMBS);
            pbQ[i / 8] |= (BYTE)(0x80 >> (i % 8));
        }
    }
    // a remainder: the divisor is not a factor (a wrong prime), not an error of the arithmetic
    fExact = BigIsZero(rgdwRemainder, NK_BIG_LIMBS);

Cleanup:
    // the divisor and the remainder are secret material
    SecureZeroMemory(rgdwDivisor, sizeof(rgdwDivisor));
    SecureZeroMemory(rgdwRemainder, sizeof(rgdwRemainder));
    return fExact;
}

// n = a * b, big-endian, pbN of cbA + cbB bytes: the modulus of a key rebuilt from its two primes
VOID NkBigMultiply(_In_reads_bytes_(cbA) const BYTE* pbA, _In_ DWORD cbA, _In_reads_bytes_(cbB) const BYTE* pbB, _In_ DWORD cbB,
    _Out_writes_bytes_all_(cbA + cbB) BYTE* pbN)
{
    ZeroMemory(pbN, (SIZE_T)cbA + cbB);
    // schoolbook, least significant bytes first; the carry stays below 2^16
    for (DWORD i = 0; i < cbA; i++)
    {
        DWORD dwCarry = 0;
        DWORD dwA = pbA[cbA - 1 - i];
        for (DWORD j = 0; j < cbB; j++)
        {
            DWORD iOut = cbA + cbB - 1 - i - j;
            DWORD dwSum = pbN[iOut] + dwA * pbB[cbB - 1 - j] + dwCarry;
            pbN[iOut] = (BYTE)dwSum;
            dwCarry = dwSum >> 8;
        }
        pbN[cbA - 1 - i] = (BYTE)dwCarry;
    }
}
