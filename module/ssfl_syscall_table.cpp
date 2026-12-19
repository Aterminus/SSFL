// SPDX-FileCopyrightText: 2026 Yo-yo-ooo
// SPDX-License-Identifier: MIT
/* SSFL 直接槽导出表：Linux 号 128..461 中不与 DOSVM/selftest 冲突的部分。
 * 由 unistd_64.h 的号码表生成；每个槽只做一件事：带编译期 Linux 号进分发器。 */
#include <kmod/kmod_module.h>
#include "ssfl_internal.h"

extern "C" const uint16_t g_ssfl_direct_nrs[] = {
    128u, 129u, 130u, 131u, 132u, 133u, 134u, 135u, 136u, 137u, 138u, 139u, 140u, 141u, 142u, 143u,
    144u, 145u, 146u, 147u, 148u, 149u, 150u, 151u, 152u, 153u, 154u, 155u, 156u, 157u, 158u, 159u,
    160u, 161u, 162u, 163u, 164u, 165u, 166u, 167u, 168u, 169u, 170u, 171u, 172u, 173u, 174u, 175u,
    176u, 177u, 178u, 179u, 180u, 181u, 182u, 183u, 184u, 185u, 186u, 187u, 188u, 189u, 190u, 191u,
    192u, 193u, 194u, 195u, 196u, 197u, 198u, 199u, 201u, 202u, 203u, 204u, 205u, 206u, 207u, 208u,
    209u, 215u, 216u, 217u, 218u, 219u, 220u, 221u, 222u, 223u, 224u, 225u, 226u, 227u, 228u, 229u,
    230u, 231u, 232u, 233u, 234u, 235u, 236u, 237u, 238u, 239u, 240u, 241u, 242u, 243u, 244u, 245u,
    246u, 247u, 248u, 249u, 250u, 251u, 252u, 253u, 254u, 255u, 256u, 257u, 258u, 259u, 260u, 261u,
    262u, 263u, 264u, 265u, 266u, 267u, 268u, 269u, 270u, 271u, 272u, 273u, 274u, 275u, 276u, 277u,
    278u, 279u, 280u, 281u, 282u, 283u, 284u, 285u, 286u, 287u, 288u, 289u, 290u, 291u, 292u, 293u,
    294u, 295u, 296u, 297u, 298u, 299u, 300u, 301u, 302u, 303u, 304u, 305u, 306u, 307u, 308u, 309u,
    310u, 311u, 312u, 313u, 314u, 315u, 316u, 317u, 318u, 319u, 320u, 321u, 322u, 323u, 324u, 325u,
    326u, 327u, 328u, 329u, 330u, 331u, 332u, 333u, 334u, 424u, 425u, 426u, 427u, 428u, 429u, 430u,
    431u, 432u, 433u, 434u, 435u, 436u, 437u, 438u, 439u, 440u, 441u, 442u, 443u, 444u, 445u, 446u,
    447u, 448u, 449u, 450u, 451u, 452u, 453u, 454u, 455u, 456u, 457u, 458u, 459u, 460u, 461u,
};
extern "C" const uint32_t g_ssfl_direct_count = 239u;

static uint64_t ssfl_direct_128(uint64_t a0, uint64_t a1, uint64_t a2,
                              uint64_t a3, uint64_t a4, uint64_t a5,
                              void *frame)
{
    return ssfl_dispatch(128u, a0, a1, a2, a3, a4, a5, frame);
}
KMOD_EXPORT_SYSCALL(128u, ssfl_direct_128);

static uint64_t ssfl_direct_129(uint64_t a0, uint64_t a1, uint64_t a2,
                              uint64_t a3, uint64_t a4, uint64_t a5,
                              void *frame)
{
    return ssfl_dispatch(129u, a0, a1, a2, a3, a4, a5, frame);
}
KMOD_EXPORT_SYSCALL(129u, ssfl_direct_129);

static uint64_t ssfl_direct_130(uint64_t a0, uint64_t a1, uint64_t a2,
                              uint64_t a3, uint64_t a4, uint64_t a5,
                              void *frame)
{
    return ssfl_dispatch(130u, a0, a1, a2, a3, a4, a5, frame);
}
KMOD_EXPORT_SYSCALL(130u, ssfl_direct_130);

static uint64_t ssfl_direct_131(uint64_t a0, uint64_t a1, uint64_t a2,
                              uint64_t a3, uint64_t a4, uint64_t a5,
                              void *frame)
{
    return ssfl_dispatch(131u, a0, a1, a2, a3, a4, a5, frame);
}
KMOD_EXPORT_SYSCALL(131u, ssfl_direct_131);

static uint64_t ssfl_direct_132(uint64_t a0, uint64_t a1, uint64_t a2,
                              uint64_t a3, uint64_t a4, uint64_t a5,
                              void *frame)
{
    return ssfl_dispatch(132u, a0, a1, a2, a3, a4, a5, frame);
}
KMOD_EXPORT_SYSCALL(132u, ssfl_direct_132);

static uint64_t ssfl_direct_133(uint64_t a0, uint64_t a1, uint64_t a2,
                              uint64_t a3, uint64_t a4, uint64_t a5,
                              void *frame)
{
    return ssfl_dispatch(133u, a0, a1, a2, a3, a4, a5, frame);
}
KMOD_EXPORT_SYSCALL(133u, ssfl_direct_133);

static uint64_t ssfl_direct_134(uint64_t a0, uint64_t a1, uint64_t a2,
                              uint64_t a3, uint64_t a4, uint64_t a5,
                              void *frame)
{
    return ssfl_dispatch(134u, a0, a1, a2, a3, a4, a5, frame);
}
KMOD_EXPORT_SYSCALL(134u, ssfl_direct_134);

static uint64_t ssfl_direct_135(uint64_t a0, uint64_t a1, uint64_t a2,
                              uint64_t a3, uint64_t a4, uint64_t a5,
                              void *frame)
{
    return ssfl_dispatch(135u, a0, a1, a2, a3, a4, a5, frame);
}
KMOD_EXPORT_SYSCALL(135u, ssfl_direct_135);

static uint64_t ssfl_direct_136(uint64_t a0, uint64_t a1, uint64_t a2,
                              uint64_t a3, uint64_t a4, uint64_t a5,
                              void *frame)
{
    return ssfl_dispatch(136u, a0, a1, a2, a3, a4, a5, frame);
}
KMOD_EXPORT_SYSCALL(136u, ssfl_direct_136);

static uint64_t ssfl_direct_137(uint64_t a0, uint64_t a1, uint64_t a2,
                              uint64_t a3, uint64_t a4, uint64_t a5,
                              void *frame)
{
    return ssfl_dispatch(137u, a0, a1, a2, a3, a4, a5, frame);
}
KMOD_EXPORT_SYSCALL(137u, ssfl_direct_137);

static uint64_t ssfl_direct_138(uint64_t a0, uint64_t a1, uint64_t a2,
                              uint64_t a3, uint64_t a4, uint64_t a5,
                              void *frame)
{
    return ssfl_dispatch(138u, a0, a1, a2, a3, a4, a5, frame);
}
KMOD_EXPORT_SYSCALL(138u, ssfl_direct_138);

static uint64_t ssfl_direct_139(uint64_t a0, uint64_t a1, uint64_t a2,
                              uint64_t a3, uint64_t a4, uint64_t a5,
                              void *frame)
{
    return ssfl_dispatch(139u, a0, a1, a2, a3, a4, a5, frame);
}
KMOD_EXPORT_SYSCALL(139u, ssfl_direct_139);

static uint64_t ssfl_direct_140(uint64_t a0, uint64_t a1, uint64_t a2,
                              uint64_t a3, uint64_t a4, uint64_t a5,
                              void *frame)
{
    return ssfl_dispatch(140u, a0, a1, a2, a3, a4, a5, frame);
}
KMOD_EXPORT_SYSCALL(140u, ssfl_direct_140);

static uint64_t ssfl_direct_141(uint64_t a0, uint64_t a1, uint64_t a2,
                              uint64_t a3, uint64_t a4, uint64_t a5,
                              void *frame)
{
    return ssfl_dispatch(141u, a0, a1, a2, a3, a4, a5, frame);
}
KMOD_EXPORT_SYSCALL(141u, ssfl_direct_141);

static uint64_t ssfl_direct_142(uint64_t a0, uint64_t a1, uint64_t a2,
                              uint64_t a3, uint64_t a4, uint64_t a5,
                              void *frame)
{
    return ssfl_dispatch(142u, a0, a1, a2, a3, a4, a5, frame);
}
KMOD_EXPORT_SYSCALL(142u, ssfl_direct_142);

static uint64_t ssfl_direct_143(uint64_t a0, uint64_t a1, uint64_t a2,
                              uint64_t a3, uint64_t a4, uint64_t a5,
                              void *frame)
{
    return ssfl_dispatch(143u, a0, a1, a2, a3, a4, a5, frame);
}
KMOD_EXPORT_SYSCALL(143u, ssfl_direct_143);

static uint64_t ssfl_direct_144(uint64_t a0, uint64_t a1, uint64_t a2,
                              uint64_t a3, uint64_t a4, uint64_t a5,
                              void *frame)
{
    return ssfl_dispatch(144u, a0, a1, a2, a3, a4, a5, frame);
}
KMOD_EXPORT_SYSCALL(144u, ssfl_direct_144);

static uint64_t ssfl_direct_145(uint64_t a0, uint64_t a1, uint64_t a2,
                              uint64_t a3, uint64_t a4, uint64_t a5,
                              void *frame)
{
    return ssfl_dispatch(145u, a0, a1, a2, a3, a4, a5, frame);
}
KMOD_EXPORT_SYSCALL(145u, ssfl_direct_145);

static uint64_t ssfl_direct_146(uint64_t a0, uint64_t a1, uint64_t a2,
                              uint64_t a3, uint64_t a4, uint64_t a5,
                              void *frame)
{
    return ssfl_dispatch(146u, a0, a1, a2, a3, a4, a5, frame);
}
KMOD_EXPORT_SYSCALL(146u, ssfl_direct_146);

static uint64_t ssfl_direct_147(uint64_t a0, uint64_t a1, uint64_t a2,
                              uint64_t a3, uint64_t a4, uint64_t a5,
                              void *frame)
{
    return ssfl_dispatch(147u, a0, a1, a2, a3, a4, a5, frame);
}
KMOD_EXPORT_SYSCALL(147u, ssfl_direct_147);

static uint64_t ssfl_direct_148(uint64_t a0, uint64_t a1, uint64_t a2,
                              uint64_t a3, uint64_t a4, uint64_t a5,
                              void *frame)
{
    return ssfl_dispatch(148u, a0, a1, a2, a3, a4, a5, frame);
}
KMOD_EXPORT_SYSCALL(148u, ssfl_direct_148);

static uint64_t ssfl_direct_149(uint64_t a0, uint64_t a1, uint64_t a2,
                              uint64_t a3, uint64_t a4, uint64_t a5,
                              void *frame)
{
    return ssfl_dispatch(149u, a0, a1, a2, a3, a4, a5, frame);
}
KMOD_EXPORT_SYSCALL(149u, ssfl_direct_149);

static uint64_t ssfl_direct_150(uint64_t a0, uint64_t a1, uint64_t a2,
                              uint64_t a3, uint64_t a4, uint64_t a5,
                              void *frame)
{
    return ssfl_dispatch(150u, a0, a1, a2, a3, a4, a5, frame);
}
KMOD_EXPORT_SYSCALL(150u, ssfl_direct_150);

static uint64_t ssfl_direct_151(uint64_t a0, uint64_t a1, uint64_t a2,
                              uint64_t a3, uint64_t a4, uint64_t a5,
                              void *frame)
{
    return ssfl_dispatch(151u, a0, a1, a2, a3, a4, a5, frame);
}
KMOD_EXPORT_SYSCALL(151u, ssfl_direct_151);

static uint64_t ssfl_direct_152(uint64_t a0, uint64_t a1, uint64_t a2,
                              uint64_t a3, uint64_t a4, uint64_t a5,
                              void *frame)
{
    return ssfl_dispatch(152u, a0, a1, a2, a3, a4, a5, frame);
}
KMOD_EXPORT_SYSCALL(152u, ssfl_direct_152);

static uint64_t ssfl_direct_153(uint64_t a0, uint64_t a1, uint64_t a2,
                              uint64_t a3, uint64_t a4, uint64_t a5,
                              void *frame)
{
    return ssfl_dispatch(153u, a0, a1, a2, a3, a4, a5, frame);
}
KMOD_EXPORT_SYSCALL(153u, ssfl_direct_153);

static uint64_t ssfl_direct_154(uint64_t a0, uint64_t a1, uint64_t a2,
                              uint64_t a3, uint64_t a4, uint64_t a5,
                              void *frame)
{
    return ssfl_dispatch(154u, a0, a1, a2, a3, a4, a5, frame);
}
KMOD_EXPORT_SYSCALL(154u, ssfl_direct_154);

static uint64_t ssfl_direct_155(uint64_t a0, uint64_t a1, uint64_t a2,
                              uint64_t a3, uint64_t a4, uint64_t a5,
                              void *frame)
{
    return ssfl_dispatch(155u, a0, a1, a2, a3, a4, a5, frame);
}
KMOD_EXPORT_SYSCALL(155u, ssfl_direct_155);

static uint64_t ssfl_direct_156(uint64_t a0, uint64_t a1, uint64_t a2,
                              uint64_t a3, uint64_t a4, uint64_t a5,
                              void *frame)
{
    return ssfl_dispatch(156u, a0, a1, a2, a3, a4, a5, frame);
}
KMOD_EXPORT_SYSCALL(156u, ssfl_direct_156);

static uint64_t ssfl_direct_157(uint64_t a0, uint64_t a1, uint64_t a2,
                              uint64_t a3, uint64_t a4, uint64_t a5,
                              void *frame)
{
    return ssfl_dispatch(157u, a0, a1, a2, a3, a4, a5, frame);
}
KMOD_EXPORT_SYSCALL(157u, ssfl_direct_157);

static uint64_t ssfl_direct_158(uint64_t a0, uint64_t a1, uint64_t a2,
                              uint64_t a3, uint64_t a4, uint64_t a5,
                              void *frame)
{
    return ssfl_dispatch(158u, a0, a1, a2, a3, a4, a5, frame);
}
KMOD_EXPORT_SYSCALL(158u, ssfl_direct_158);

static uint64_t ssfl_direct_159(uint64_t a0, uint64_t a1, uint64_t a2,
                              uint64_t a3, uint64_t a4, uint64_t a5,
                              void *frame)
{
    return ssfl_dispatch(159u, a0, a1, a2, a3, a4, a5, frame);
}
KMOD_EXPORT_SYSCALL(159u, ssfl_direct_159);

static uint64_t ssfl_direct_160(uint64_t a0, uint64_t a1, uint64_t a2,
                              uint64_t a3, uint64_t a4, uint64_t a5,
                              void *frame)
{
    return ssfl_dispatch(160u, a0, a1, a2, a3, a4, a5, frame);
}
KMOD_EXPORT_SYSCALL(160u, ssfl_direct_160);

static uint64_t ssfl_direct_161(uint64_t a0, uint64_t a1, uint64_t a2,
                              uint64_t a3, uint64_t a4, uint64_t a5,
                              void *frame)
{
    return ssfl_dispatch(161u, a0, a1, a2, a3, a4, a5, frame);
}
KMOD_EXPORT_SYSCALL(161u, ssfl_direct_161);

static uint64_t ssfl_direct_162(uint64_t a0, uint64_t a1, uint64_t a2,
                              uint64_t a3, uint64_t a4, uint64_t a5,
                              void *frame)
{
    return ssfl_dispatch(162u, a0, a1, a2, a3, a4, a5, frame);
}
KMOD_EXPORT_SYSCALL(162u, ssfl_direct_162);

static uint64_t ssfl_direct_163(uint64_t a0, uint64_t a1, uint64_t a2,
                              uint64_t a3, uint64_t a4, uint64_t a5,
                              void *frame)
{
    return ssfl_dispatch(163u, a0, a1, a2, a3, a4, a5, frame);
}
KMOD_EXPORT_SYSCALL(163u, ssfl_direct_163);

static uint64_t ssfl_direct_164(uint64_t a0, uint64_t a1, uint64_t a2,
                              uint64_t a3, uint64_t a4, uint64_t a5,
                              void *frame)
{
    return ssfl_dispatch(164u, a0, a1, a2, a3, a4, a5, frame);
}
KMOD_EXPORT_SYSCALL(164u, ssfl_direct_164);

static uint64_t ssfl_direct_165(uint64_t a0, uint64_t a1, uint64_t a2,
                              uint64_t a3, uint64_t a4, uint64_t a5,
                              void *frame)
{
    return ssfl_dispatch(165u, a0, a1, a2, a3, a4, a5, frame);
}
KMOD_EXPORT_SYSCALL(165u, ssfl_direct_165);

static uint64_t ssfl_direct_166(uint64_t a0, uint64_t a1, uint64_t a2,
                              uint64_t a3, uint64_t a4, uint64_t a5,
                              void *frame)
{
    return ssfl_dispatch(166u, a0, a1, a2, a3, a4, a5, frame);
}
KMOD_EXPORT_SYSCALL(166u, ssfl_direct_166);

static uint64_t ssfl_direct_167(uint64_t a0, uint64_t a1, uint64_t a2,
                              uint64_t a3, uint64_t a4, uint64_t a5,
                              void *frame)
{
    return ssfl_dispatch(167u, a0, a1, a2, a3, a4, a5, frame);
}
KMOD_EXPORT_SYSCALL(167u, ssfl_direct_167);

static uint64_t ssfl_direct_168(uint64_t a0, uint64_t a1, uint64_t a2,
                              uint64_t a3, uint64_t a4, uint64_t a5,
                              void *frame)
{
    return ssfl_dispatch(168u, a0, a1, a2, a3, a4, a5, frame);
}
KMOD_EXPORT_SYSCALL(168u, ssfl_direct_168);

static uint64_t ssfl_direct_169(uint64_t a0, uint64_t a1, uint64_t a2,
                              uint64_t a3, uint64_t a4, uint64_t a5,
                              void *frame)
{
    return ssfl_dispatch(169u, a0, a1, a2, a3, a4, a5, frame);
}
KMOD_EXPORT_SYSCALL(169u, ssfl_direct_169);

static uint64_t ssfl_direct_170(uint64_t a0, uint64_t a1, uint64_t a2,
                              uint64_t a3, uint64_t a4, uint64_t a5,
                              void *frame)
{
    return ssfl_dispatch(170u, a0, a1, a2, a3, a4, a5, frame);
}
KMOD_EXPORT_SYSCALL(170u, ssfl_direct_170);

static uint64_t ssfl_direct_171(uint64_t a0, uint64_t a1, uint64_t a2,
                              uint64_t a3, uint64_t a4, uint64_t a5,
                              void *frame)
{
    return ssfl_dispatch(171u, a0, a1, a2, a3, a4, a5, frame);
}
KMOD_EXPORT_SYSCALL(171u, ssfl_direct_171);

static uint64_t ssfl_direct_172(uint64_t a0, uint64_t a1, uint64_t a2,
                              uint64_t a3, uint64_t a4, uint64_t a5,
                              void *frame)
{
    return ssfl_dispatch(172u, a0, a1, a2, a3, a4, a5, frame);
}
KMOD_EXPORT_SYSCALL(172u, ssfl_direct_172);

static uint64_t ssfl_direct_173(uint64_t a0, uint64_t a1, uint64_t a2,
                              uint64_t a3, uint64_t a4, uint64_t a5,
                              void *frame)
{
    return ssfl_dispatch(173u, a0, a1, a2, a3, a4, a5, frame);
}
KMOD_EXPORT_SYSCALL(173u, ssfl_direct_173);

static uint64_t ssfl_direct_174(uint64_t a0, uint64_t a1, uint64_t a2,
                              uint64_t a3, uint64_t a4, uint64_t a5,
                              void *frame)
{
    return ssfl_dispatch(174u, a0, a1, a2, a3, a4, a5, frame);
}
KMOD_EXPORT_SYSCALL(174u, ssfl_direct_174);

static uint64_t ssfl_direct_175(uint64_t a0, uint64_t a1, uint64_t a2,
                              uint64_t a3, uint64_t a4, uint64_t a5,
                              void *frame)
{
    return ssfl_dispatch(175u, a0, a1, a2, a3, a4, a5, frame);
}
KMOD_EXPORT_SYSCALL(175u, ssfl_direct_175);

static uint64_t ssfl_direct_176(uint64_t a0, uint64_t a1, uint64_t a2,
                              uint64_t a3, uint64_t a4, uint64_t a5,
                              void *frame)
{
    return ssfl_dispatch(176u, a0, a1, a2, a3, a4, a5, frame);
}
KMOD_EXPORT_SYSCALL(176u, ssfl_direct_176);

static uint64_t ssfl_direct_177(uint64_t a0, uint64_t a1, uint64_t a2,
                              uint64_t a3, uint64_t a4, uint64_t a5,
                              void *frame)
{
    return ssfl_dispatch(177u, a0, a1, a2, a3, a4, a5, frame);
}
KMOD_EXPORT_SYSCALL(177u, ssfl_direct_177);

static uint64_t ssfl_direct_178(uint64_t a0, uint64_t a1, uint64_t a2,
                              uint64_t a3, uint64_t a4, uint64_t a5,
                              void *frame)
{
    return ssfl_dispatch(178u, a0, a1, a2, a3, a4, a5, frame);
}
KMOD_EXPORT_SYSCALL(178u, ssfl_direct_178);

static uint64_t ssfl_direct_179(uint64_t a0, uint64_t a1, uint64_t a2,
                              uint64_t a3, uint64_t a4, uint64_t a5,
                              void *frame)
{
    return ssfl_dispatch(179u, a0, a1, a2, a3, a4, a5, frame);
}
KMOD_EXPORT_SYSCALL(179u, ssfl_direct_179);

static uint64_t ssfl_direct_180(uint64_t a0, uint64_t a1, uint64_t a2,
                              uint64_t a3, uint64_t a4, uint64_t a5,
                              void *frame)
{
    return ssfl_dispatch(180u, a0, a1, a2, a3, a4, a5, frame);
}
KMOD_EXPORT_SYSCALL(180u, ssfl_direct_180);

static uint64_t ssfl_direct_181(uint64_t a0, uint64_t a1, uint64_t a2,
                              uint64_t a3, uint64_t a4, uint64_t a5,
                              void *frame)
{
    return ssfl_dispatch(181u, a0, a1, a2, a3, a4, a5, frame);
}
KMOD_EXPORT_SYSCALL(181u, ssfl_direct_181);

static uint64_t ssfl_direct_182(uint64_t a0, uint64_t a1, uint64_t a2,
                              uint64_t a3, uint64_t a4, uint64_t a5,
                              void *frame)
{
    return ssfl_dispatch(182u, a0, a1, a2, a3, a4, a5, frame);
}
KMOD_EXPORT_SYSCALL(182u, ssfl_direct_182);

static uint64_t ssfl_direct_183(uint64_t a0, uint64_t a1, uint64_t a2,
                              uint64_t a3, uint64_t a4, uint64_t a5,
                              void *frame)
{
    return ssfl_dispatch(183u, a0, a1, a2, a3, a4, a5, frame);
}
KMOD_EXPORT_SYSCALL(183u, ssfl_direct_183);

static uint64_t ssfl_direct_184(uint64_t a0, uint64_t a1, uint64_t a2,
                              uint64_t a3, uint64_t a4, uint64_t a5,
                              void *frame)
{
    return ssfl_dispatch(184u, a0, a1, a2, a3, a4, a5, frame);
}
KMOD_EXPORT_SYSCALL(184u, ssfl_direct_184);

static uint64_t ssfl_direct_185(uint64_t a0, uint64_t a1, uint64_t a2,
                              uint64_t a3, uint64_t a4, uint64_t a5,
                              void *frame)
{
    return ssfl_dispatch(185u, a0, a1, a2, a3, a4, a5, frame);
}
KMOD_EXPORT_SYSCALL(185u, ssfl_direct_185);

static uint64_t ssfl_direct_186(uint64_t a0, uint64_t a1, uint64_t a2,
                              uint64_t a3, uint64_t a4, uint64_t a5,
                              void *frame)
{
    return ssfl_dispatch(186u, a0, a1, a2, a3, a4, a5, frame);
}
KMOD_EXPORT_SYSCALL(186u, ssfl_direct_186);

static uint64_t ssfl_direct_187(uint64_t a0, uint64_t a1, uint64_t a2,
                              uint64_t a3, uint64_t a4, uint64_t a5,
                              void *frame)
{
    return ssfl_dispatch(187u, a0, a1, a2, a3, a4, a5, frame);
}
KMOD_EXPORT_SYSCALL(187u, ssfl_direct_187);

static uint64_t ssfl_direct_188(uint64_t a0, uint64_t a1, uint64_t a2,
                              uint64_t a3, uint64_t a4, uint64_t a5,
                              void *frame)
{
    return ssfl_dispatch(188u, a0, a1, a2, a3, a4, a5, frame);
}
KMOD_EXPORT_SYSCALL(188u, ssfl_direct_188);

static uint64_t ssfl_direct_189(uint64_t a0, uint64_t a1, uint64_t a2,
                              uint64_t a3, uint64_t a4, uint64_t a5,
                              void *frame)
{
    return ssfl_dispatch(189u, a0, a1, a2, a3, a4, a5, frame);
}
KMOD_EXPORT_SYSCALL(189u, ssfl_direct_189);

static uint64_t ssfl_direct_190(uint64_t a0, uint64_t a1, uint64_t a2,
                              uint64_t a3, uint64_t a4, uint64_t a5,
                              void *frame)
{
    return ssfl_dispatch(190u, a0, a1, a2, a3, a4, a5, frame);
}
KMOD_EXPORT_SYSCALL(190u, ssfl_direct_190);

static uint64_t ssfl_direct_191(uint64_t a0, uint64_t a1, uint64_t a2,
                              uint64_t a3, uint64_t a4, uint64_t a5,
                              void *frame)
{
    return ssfl_dispatch(191u, a0, a1, a2, a3, a4, a5, frame);
}
KMOD_EXPORT_SYSCALL(191u, ssfl_direct_191);

static uint64_t ssfl_direct_192(uint64_t a0, uint64_t a1, uint64_t a2,
                              uint64_t a3, uint64_t a4, uint64_t a5,
                              void *frame)
{
    return ssfl_dispatch(192u, a0, a1, a2, a3, a4, a5, frame);
}
KMOD_EXPORT_SYSCALL(192u, ssfl_direct_192);

static uint64_t ssfl_direct_193(uint64_t a0, uint64_t a1, uint64_t a2,
                              uint64_t a3, uint64_t a4, uint64_t a5,
                              void *frame)
{
    return ssfl_dispatch(193u, a0, a1, a2, a3, a4, a5, frame);
}
KMOD_EXPORT_SYSCALL(193u, ssfl_direct_193);

static uint64_t ssfl_direct_194(uint64_t a0, uint64_t a1, uint64_t a2,
                              uint64_t a3, uint64_t a4, uint64_t a5,
                              void *frame)
{
    return ssfl_dispatch(194u, a0, a1, a2, a3, a4, a5, frame);
}
KMOD_EXPORT_SYSCALL(194u, ssfl_direct_194);

static uint64_t ssfl_direct_195(uint64_t a0, uint64_t a1, uint64_t a2,
                              uint64_t a3, uint64_t a4, uint64_t a5,
                              void *frame)
{
    return ssfl_dispatch(195u, a0, a1, a2, a3, a4, a5, frame);
}
KMOD_EXPORT_SYSCALL(195u, ssfl_direct_195);

static uint64_t ssfl_direct_196(uint64_t a0, uint64_t a1, uint64_t a2,
                              uint64_t a3, uint64_t a4, uint64_t a5,
                              void *frame)
{
    return ssfl_dispatch(196u, a0, a1, a2, a3, a4, a5, frame);
}
KMOD_EXPORT_SYSCALL(196u, ssfl_direct_196);

static uint64_t ssfl_direct_197(uint64_t a0, uint64_t a1, uint64_t a2,
                              uint64_t a3, uint64_t a4, uint64_t a5,
                              void *frame)
{
    return ssfl_dispatch(197u, a0, a1, a2, a3, a4, a5, frame);
}
KMOD_EXPORT_SYSCALL(197u, ssfl_direct_197);

static uint64_t ssfl_direct_198(uint64_t a0, uint64_t a1, uint64_t a2,
                              uint64_t a3, uint64_t a4, uint64_t a5,
                              void *frame)
{
    return ssfl_dispatch(198u, a0, a1, a2, a3, a4, a5, frame);
}
KMOD_EXPORT_SYSCALL(198u, ssfl_direct_198);

static uint64_t ssfl_direct_199(uint64_t a0, uint64_t a1, uint64_t a2,
                              uint64_t a3, uint64_t a4, uint64_t a5,
                              void *frame)
{
    return ssfl_dispatch(199u, a0, a1, a2, a3, a4, a5, frame);
}
KMOD_EXPORT_SYSCALL(199u, ssfl_direct_199);

static uint64_t ssfl_direct_201(uint64_t a0, uint64_t a1, uint64_t a2,
                              uint64_t a3, uint64_t a4, uint64_t a5,
                              void *frame)
{
    return ssfl_dispatch(201u, a0, a1, a2, a3, a4, a5, frame);
}
KMOD_EXPORT_SYSCALL(201u, ssfl_direct_201);

static uint64_t ssfl_direct_202(uint64_t a0, uint64_t a1, uint64_t a2,
                              uint64_t a3, uint64_t a4, uint64_t a5,
                              void *frame)
{
    return ssfl_dispatch(202u, a0, a1, a2, a3, a4, a5, frame);
}
KMOD_EXPORT_SYSCALL(202u, ssfl_direct_202);

static uint64_t ssfl_direct_203(uint64_t a0, uint64_t a1, uint64_t a2,
                              uint64_t a3, uint64_t a4, uint64_t a5,
                              void *frame)
{
    return ssfl_dispatch(203u, a0, a1, a2, a3, a4, a5, frame);
}
KMOD_EXPORT_SYSCALL(203u, ssfl_direct_203);

static uint64_t ssfl_direct_204(uint64_t a0, uint64_t a1, uint64_t a2,
                              uint64_t a3, uint64_t a4, uint64_t a5,
                              void *frame)
{
    return ssfl_dispatch(204u, a0, a1, a2, a3, a4, a5, frame);
}
KMOD_EXPORT_SYSCALL(204u, ssfl_direct_204);

static uint64_t ssfl_direct_205(uint64_t a0, uint64_t a1, uint64_t a2,
                              uint64_t a3, uint64_t a4, uint64_t a5,
                              void *frame)
{
    return ssfl_dispatch(205u, a0, a1, a2, a3, a4, a5, frame);
}
KMOD_EXPORT_SYSCALL(205u, ssfl_direct_205);

static uint64_t ssfl_direct_206(uint64_t a0, uint64_t a1, uint64_t a2,
                              uint64_t a3, uint64_t a4, uint64_t a5,
                              void *frame)
{
    return ssfl_dispatch(206u, a0, a1, a2, a3, a4, a5, frame);
}
KMOD_EXPORT_SYSCALL(206u, ssfl_direct_206);

static uint64_t ssfl_direct_207(uint64_t a0, uint64_t a1, uint64_t a2,
                              uint64_t a3, uint64_t a4, uint64_t a5,
                              void *frame)
{
    return ssfl_dispatch(207u, a0, a1, a2, a3, a4, a5, frame);
}
KMOD_EXPORT_SYSCALL(207u, ssfl_direct_207);

static uint64_t ssfl_direct_208(uint64_t a0, uint64_t a1, uint64_t a2,
                              uint64_t a3, uint64_t a4, uint64_t a5,
                              void *frame)
{
    return ssfl_dispatch(208u, a0, a1, a2, a3, a4, a5, frame);
}
KMOD_EXPORT_SYSCALL(208u, ssfl_direct_208);

static uint64_t ssfl_direct_209(uint64_t a0, uint64_t a1, uint64_t a2,
                              uint64_t a3, uint64_t a4, uint64_t a5,
                              void *frame)
{
    return ssfl_dispatch(209u, a0, a1, a2, a3, a4, a5, frame);
}
KMOD_EXPORT_SYSCALL(209u, ssfl_direct_209);

static uint64_t ssfl_direct_215(uint64_t a0, uint64_t a1, uint64_t a2,
                              uint64_t a3, uint64_t a4, uint64_t a5,
                              void *frame)
{
    return ssfl_dispatch(215u, a0, a1, a2, a3, a4, a5, frame);
}
KMOD_EXPORT_SYSCALL(215u, ssfl_direct_215);

static uint64_t ssfl_direct_216(uint64_t a0, uint64_t a1, uint64_t a2,
                              uint64_t a3, uint64_t a4, uint64_t a5,
                              void *frame)
{
    return ssfl_dispatch(216u, a0, a1, a2, a3, a4, a5, frame);
}
KMOD_EXPORT_SYSCALL(216u, ssfl_direct_216);

static uint64_t ssfl_direct_217(uint64_t a0, uint64_t a1, uint64_t a2,
                              uint64_t a3, uint64_t a4, uint64_t a5,
                              void *frame)
{
    return ssfl_dispatch(217u, a0, a1, a2, a3, a4, a5, frame);
}
KMOD_EXPORT_SYSCALL(217u, ssfl_direct_217);

static uint64_t ssfl_direct_218(uint64_t a0, uint64_t a1, uint64_t a2,
                              uint64_t a3, uint64_t a4, uint64_t a5,
                              void *frame)
{
    return ssfl_dispatch(218u, a0, a1, a2, a3, a4, a5, frame);
}
KMOD_EXPORT_SYSCALL(218u, ssfl_direct_218);

static uint64_t ssfl_direct_219(uint64_t a0, uint64_t a1, uint64_t a2,
                              uint64_t a3, uint64_t a4, uint64_t a5,
                              void *frame)
{
    return ssfl_dispatch(219u, a0, a1, a2, a3, a4, a5, frame);
}
KMOD_EXPORT_SYSCALL(219u, ssfl_direct_219);

static uint64_t ssfl_direct_220(uint64_t a0, uint64_t a1, uint64_t a2,
                              uint64_t a3, uint64_t a4, uint64_t a5,
                              void *frame)
{
    return ssfl_dispatch(220u, a0, a1, a2, a3, a4, a5, frame);
}
KMOD_EXPORT_SYSCALL(220u, ssfl_direct_220);

static uint64_t ssfl_direct_221(uint64_t a0, uint64_t a1, uint64_t a2,
                              uint64_t a3, uint64_t a4, uint64_t a5,
                              void *frame)
{
    return ssfl_dispatch(221u, a0, a1, a2, a3, a4, a5, frame);
}
KMOD_EXPORT_SYSCALL(221u, ssfl_direct_221);

static uint64_t ssfl_direct_222(uint64_t a0, uint64_t a1, uint64_t a2,
                              uint64_t a3, uint64_t a4, uint64_t a5,
                              void *frame)
{
    return ssfl_dispatch(222u, a0, a1, a2, a3, a4, a5, frame);
}
KMOD_EXPORT_SYSCALL(222u, ssfl_direct_222);

static uint64_t ssfl_direct_223(uint64_t a0, uint64_t a1, uint64_t a2,
                              uint64_t a3, uint64_t a4, uint64_t a5,
                              void *frame)
{
    return ssfl_dispatch(223u, a0, a1, a2, a3, a4, a5, frame);
}
KMOD_EXPORT_SYSCALL(223u, ssfl_direct_223);

static uint64_t ssfl_direct_224(uint64_t a0, uint64_t a1, uint64_t a2,
                              uint64_t a3, uint64_t a4, uint64_t a5,
                              void *frame)
{
    return ssfl_dispatch(224u, a0, a1, a2, a3, a4, a5, frame);
}
KMOD_EXPORT_SYSCALL(224u, ssfl_direct_224);

static uint64_t ssfl_direct_225(uint64_t a0, uint64_t a1, uint64_t a2,
                              uint64_t a3, uint64_t a4, uint64_t a5,
                              void *frame)
{
    return ssfl_dispatch(225u, a0, a1, a2, a3, a4, a5, frame);
}
KMOD_EXPORT_SYSCALL(225u, ssfl_direct_225);

static uint64_t ssfl_direct_226(uint64_t a0, uint64_t a1, uint64_t a2,
                              uint64_t a3, uint64_t a4, uint64_t a5,
                              void *frame)
{
    return ssfl_dispatch(226u, a0, a1, a2, a3, a4, a5, frame);
}
KMOD_EXPORT_SYSCALL(226u, ssfl_direct_226);

static uint64_t ssfl_direct_227(uint64_t a0, uint64_t a1, uint64_t a2,
                              uint64_t a3, uint64_t a4, uint64_t a5,
                              void *frame)
{
    return ssfl_dispatch(227u, a0, a1, a2, a3, a4, a5, frame);
}
KMOD_EXPORT_SYSCALL(227u, ssfl_direct_227);

static uint64_t ssfl_direct_228(uint64_t a0, uint64_t a1, uint64_t a2,
                              uint64_t a3, uint64_t a4, uint64_t a5,
                              void *frame)
{
    return ssfl_dispatch(228u, a0, a1, a2, a3, a4, a5, frame);
}
KMOD_EXPORT_SYSCALL(228u, ssfl_direct_228);

static uint64_t ssfl_direct_229(uint64_t a0, uint64_t a1, uint64_t a2,
                              uint64_t a3, uint64_t a4, uint64_t a5,
                              void *frame)
{
    return ssfl_dispatch(229u, a0, a1, a2, a3, a4, a5, frame);
}
KMOD_EXPORT_SYSCALL(229u, ssfl_direct_229);

static uint64_t ssfl_direct_230(uint64_t a0, uint64_t a1, uint64_t a2,
                              uint64_t a3, uint64_t a4, uint64_t a5,
                              void *frame)
{
    return ssfl_dispatch(230u, a0, a1, a2, a3, a4, a5, frame);
}
KMOD_EXPORT_SYSCALL(230u, ssfl_direct_230);

static uint64_t ssfl_direct_231(uint64_t a0, uint64_t a1, uint64_t a2,
                              uint64_t a3, uint64_t a4, uint64_t a5,
                              void *frame)
{
    return ssfl_dispatch(231u, a0, a1, a2, a3, a4, a5, frame);
}
KMOD_EXPORT_SYSCALL(231u, ssfl_direct_231);

static uint64_t ssfl_direct_232(uint64_t a0, uint64_t a1, uint64_t a2,
                              uint64_t a3, uint64_t a4, uint64_t a5,
                              void *frame)
{
    return ssfl_dispatch(232u, a0, a1, a2, a3, a4, a5, frame);
}
KMOD_EXPORT_SYSCALL(232u, ssfl_direct_232);

static uint64_t ssfl_direct_233(uint64_t a0, uint64_t a1, uint64_t a2,
                              uint64_t a3, uint64_t a4, uint64_t a5,
                              void *frame)
{
    return ssfl_dispatch(233u, a0, a1, a2, a3, a4, a5, frame);
}
KMOD_EXPORT_SYSCALL(233u, ssfl_direct_233);

static uint64_t ssfl_direct_234(uint64_t a0, uint64_t a1, uint64_t a2,
                              uint64_t a3, uint64_t a4, uint64_t a5,
                              void *frame)
{
    return ssfl_dispatch(234u, a0, a1, a2, a3, a4, a5, frame);
}
KMOD_EXPORT_SYSCALL(234u, ssfl_direct_234);

static uint64_t ssfl_direct_235(uint64_t a0, uint64_t a1, uint64_t a2,
                              uint64_t a3, uint64_t a4, uint64_t a5,
                              void *frame)
{
    return ssfl_dispatch(235u, a0, a1, a2, a3, a4, a5, frame);
}
KMOD_EXPORT_SYSCALL(235u, ssfl_direct_235);

static uint64_t ssfl_direct_236(uint64_t a0, uint64_t a1, uint64_t a2,
                              uint64_t a3, uint64_t a4, uint64_t a5,
                              void *frame)
{
    return ssfl_dispatch(236u, a0, a1, a2, a3, a4, a5, frame);
}
KMOD_EXPORT_SYSCALL(236u, ssfl_direct_236);

static uint64_t ssfl_direct_237(uint64_t a0, uint64_t a1, uint64_t a2,
                              uint64_t a3, uint64_t a4, uint64_t a5,
                              void *frame)
{
    return ssfl_dispatch(237u, a0, a1, a2, a3, a4, a5, frame);
}
KMOD_EXPORT_SYSCALL(237u, ssfl_direct_237);

static uint64_t ssfl_direct_238(uint64_t a0, uint64_t a1, uint64_t a2,
                              uint64_t a3, uint64_t a4, uint64_t a5,
                              void *frame)
{
    return ssfl_dispatch(238u, a0, a1, a2, a3, a4, a5, frame);
}
KMOD_EXPORT_SYSCALL(238u, ssfl_direct_238);

static uint64_t ssfl_direct_239(uint64_t a0, uint64_t a1, uint64_t a2,
                              uint64_t a3, uint64_t a4, uint64_t a5,
                              void *frame)
{
    return ssfl_dispatch(239u, a0, a1, a2, a3, a4, a5, frame);
}
KMOD_EXPORT_SYSCALL(239u, ssfl_direct_239);

static uint64_t ssfl_direct_240(uint64_t a0, uint64_t a1, uint64_t a2,
                              uint64_t a3, uint64_t a4, uint64_t a5,
                              void *frame)
{
    return ssfl_dispatch(240u, a0, a1, a2, a3, a4, a5, frame);
}
KMOD_EXPORT_SYSCALL(240u, ssfl_direct_240);

static uint64_t ssfl_direct_241(uint64_t a0, uint64_t a1, uint64_t a2,
                              uint64_t a3, uint64_t a4, uint64_t a5,
                              void *frame)
{
    return ssfl_dispatch(241u, a0, a1, a2, a3, a4, a5, frame);
}
KMOD_EXPORT_SYSCALL(241u, ssfl_direct_241);

static uint64_t ssfl_direct_242(uint64_t a0, uint64_t a1, uint64_t a2,
                              uint64_t a3, uint64_t a4, uint64_t a5,
                              void *frame)
{
    return ssfl_dispatch(242u, a0, a1, a2, a3, a4, a5, frame);
}
KMOD_EXPORT_SYSCALL(242u, ssfl_direct_242);

static uint64_t ssfl_direct_243(uint64_t a0, uint64_t a1, uint64_t a2,
                              uint64_t a3, uint64_t a4, uint64_t a5,
                              void *frame)
{
    return ssfl_dispatch(243u, a0, a1, a2, a3, a4, a5, frame);
}
KMOD_EXPORT_SYSCALL(243u, ssfl_direct_243);

static uint64_t ssfl_direct_244(uint64_t a0, uint64_t a1, uint64_t a2,
                              uint64_t a3, uint64_t a4, uint64_t a5,
                              void *frame)
{
    return ssfl_dispatch(244u, a0, a1, a2, a3, a4, a5, frame);
}
KMOD_EXPORT_SYSCALL(244u, ssfl_direct_244);

static uint64_t ssfl_direct_245(uint64_t a0, uint64_t a1, uint64_t a2,
                              uint64_t a3, uint64_t a4, uint64_t a5,
                              void *frame)
{
    return ssfl_dispatch(245u, a0, a1, a2, a3, a4, a5, frame);
}
KMOD_EXPORT_SYSCALL(245u, ssfl_direct_245);

static uint64_t ssfl_direct_246(uint64_t a0, uint64_t a1, uint64_t a2,
                              uint64_t a3, uint64_t a4, uint64_t a5,
                              void *frame)
{
    return ssfl_dispatch(246u, a0, a1, a2, a3, a4, a5, frame);
}
KMOD_EXPORT_SYSCALL(246u, ssfl_direct_246);

static uint64_t ssfl_direct_247(uint64_t a0, uint64_t a1, uint64_t a2,
                              uint64_t a3, uint64_t a4, uint64_t a5,
                              void *frame)
{
    return ssfl_dispatch(247u, a0, a1, a2, a3, a4, a5, frame);
}
KMOD_EXPORT_SYSCALL(247u, ssfl_direct_247);

static uint64_t ssfl_direct_248(uint64_t a0, uint64_t a1, uint64_t a2,
                              uint64_t a3, uint64_t a4, uint64_t a5,
                              void *frame)
{
    return ssfl_dispatch(248u, a0, a1, a2, a3, a4, a5, frame);
}
KMOD_EXPORT_SYSCALL(248u, ssfl_direct_248);

static uint64_t ssfl_direct_249(uint64_t a0, uint64_t a1, uint64_t a2,
                              uint64_t a3, uint64_t a4, uint64_t a5,
                              void *frame)
{
    return ssfl_dispatch(249u, a0, a1, a2, a3, a4, a5, frame);
}
KMOD_EXPORT_SYSCALL(249u, ssfl_direct_249);

static uint64_t ssfl_direct_250(uint64_t a0, uint64_t a1, uint64_t a2,
                              uint64_t a3, uint64_t a4, uint64_t a5,
                              void *frame)
{
    return ssfl_dispatch(250u, a0, a1, a2, a3, a4, a5, frame);
}
KMOD_EXPORT_SYSCALL(250u, ssfl_direct_250);

static uint64_t ssfl_direct_251(uint64_t a0, uint64_t a1, uint64_t a2,
                              uint64_t a3, uint64_t a4, uint64_t a5,
                              void *frame)
{
    return ssfl_dispatch(251u, a0, a1, a2, a3, a4, a5, frame);
}
KMOD_EXPORT_SYSCALL(251u, ssfl_direct_251);

static uint64_t ssfl_direct_252(uint64_t a0, uint64_t a1, uint64_t a2,
                              uint64_t a3, uint64_t a4, uint64_t a5,
                              void *frame)
{
    return ssfl_dispatch(252u, a0, a1, a2, a3, a4, a5, frame);
}
KMOD_EXPORT_SYSCALL(252u, ssfl_direct_252);

static uint64_t ssfl_direct_253(uint64_t a0, uint64_t a1, uint64_t a2,
                              uint64_t a3, uint64_t a4, uint64_t a5,
                              void *frame)
{
    return ssfl_dispatch(253u, a0, a1, a2, a3, a4, a5, frame);
}
KMOD_EXPORT_SYSCALL(253u, ssfl_direct_253);

static uint64_t ssfl_direct_254(uint64_t a0, uint64_t a1, uint64_t a2,
                              uint64_t a3, uint64_t a4, uint64_t a5,
                              void *frame)
{
    return ssfl_dispatch(254u, a0, a1, a2, a3, a4, a5, frame);
}
KMOD_EXPORT_SYSCALL(254u, ssfl_direct_254);

static uint64_t ssfl_direct_255(uint64_t a0, uint64_t a1, uint64_t a2,
                              uint64_t a3, uint64_t a4, uint64_t a5,
                              void *frame)
{
    return ssfl_dispatch(255u, a0, a1, a2, a3, a4, a5, frame);
}
KMOD_EXPORT_SYSCALL(255u, ssfl_direct_255);

static uint64_t ssfl_direct_256(uint64_t a0, uint64_t a1, uint64_t a2,
                              uint64_t a3, uint64_t a4, uint64_t a5,
                              void *frame)
{
    return ssfl_dispatch(256u, a0, a1, a2, a3, a4, a5, frame);
}
KMOD_EXPORT_SYSCALL(256u, ssfl_direct_256);

static uint64_t ssfl_direct_257(uint64_t a0, uint64_t a1, uint64_t a2,
                              uint64_t a3, uint64_t a4, uint64_t a5,
                              void *frame)
{
    return ssfl_dispatch(257u, a0, a1, a2, a3, a4, a5, frame);
}
KMOD_EXPORT_SYSCALL(257u, ssfl_direct_257);

static uint64_t ssfl_direct_258(uint64_t a0, uint64_t a1, uint64_t a2,
                              uint64_t a3, uint64_t a4, uint64_t a5,
                              void *frame)
{
    return ssfl_dispatch(258u, a0, a1, a2, a3, a4, a5, frame);
}
KMOD_EXPORT_SYSCALL(258u, ssfl_direct_258);

static uint64_t ssfl_direct_259(uint64_t a0, uint64_t a1, uint64_t a2,
                              uint64_t a3, uint64_t a4, uint64_t a5,
                              void *frame)
{
    return ssfl_dispatch(259u, a0, a1, a2, a3, a4, a5, frame);
}
KMOD_EXPORT_SYSCALL(259u, ssfl_direct_259);

static uint64_t ssfl_direct_260(uint64_t a0, uint64_t a1, uint64_t a2,
                              uint64_t a3, uint64_t a4, uint64_t a5,
                              void *frame)
{
    return ssfl_dispatch(260u, a0, a1, a2, a3, a4, a5, frame);
}
KMOD_EXPORT_SYSCALL(260u, ssfl_direct_260);

static uint64_t ssfl_direct_261(uint64_t a0, uint64_t a1, uint64_t a2,
                              uint64_t a3, uint64_t a4, uint64_t a5,
                              void *frame)
{
    return ssfl_dispatch(261u, a0, a1, a2, a3, a4, a5, frame);
}
KMOD_EXPORT_SYSCALL(261u, ssfl_direct_261);

static uint64_t ssfl_direct_262(uint64_t a0, uint64_t a1, uint64_t a2,
                              uint64_t a3, uint64_t a4, uint64_t a5,
                              void *frame)
{
    return ssfl_dispatch(262u, a0, a1, a2, a3, a4, a5, frame);
}
KMOD_EXPORT_SYSCALL(262u, ssfl_direct_262);

static uint64_t ssfl_direct_263(uint64_t a0, uint64_t a1, uint64_t a2,
                              uint64_t a3, uint64_t a4, uint64_t a5,
                              void *frame)
{
    return ssfl_dispatch(263u, a0, a1, a2, a3, a4, a5, frame);
}
KMOD_EXPORT_SYSCALL(263u, ssfl_direct_263);

static uint64_t ssfl_direct_264(uint64_t a0, uint64_t a1, uint64_t a2,
                              uint64_t a3, uint64_t a4, uint64_t a5,
                              void *frame)
{
    return ssfl_dispatch(264u, a0, a1, a2, a3, a4, a5, frame);
}
KMOD_EXPORT_SYSCALL(264u, ssfl_direct_264);

static uint64_t ssfl_direct_265(uint64_t a0, uint64_t a1, uint64_t a2,
                              uint64_t a3, uint64_t a4, uint64_t a5,
                              void *frame)
{
    return ssfl_dispatch(265u, a0, a1, a2, a3, a4, a5, frame);
}
KMOD_EXPORT_SYSCALL(265u, ssfl_direct_265);

static uint64_t ssfl_direct_266(uint64_t a0, uint64_t a1, uint64_t a2,
                              uint64_t a3, uint64_t a4, uint64_t a5,
                              void *frame)
{
    return ssfl_dispatch(266u, a0, a1, a2, a3, a4, a5, frame);
}
KMOD_EXPORT_SYSCALL(266u, ssfl_direct_266);

static uint64_t ssfl_direct_267(uint64_t a0, uint64_t a1, uint64_t a2,
                              uint64_t a3, uint64_t a4, uint64_t a5,
                              void *frame)
{
    return ssfl_dispatch(267u, a0, a1, a2, a3, a4, a5, frame);
}
KMOD_EXPORT_SYSCALL(267u, ssfl_direct_267);

static uint64_t ssfl_direct_268(uint64_t a0, uint64_t a1, uint64_t a2,
                              uint64_t a3, uint64_t a4, uint64_t a5,
                              void *frame)
{
    return ssfl_dispatch(268u, a0, a1, a2, a3, a4, a5, frame);
}
KMOD_EXPORT_SYSCALL(268u, ssfl_direct_268);

static uint64_t ssfl_direct_269(uint64_t a0, uint64_t a1, uint64_t a2,
                              uint64_t a3, uint64_t a4, uint64_t a5,
                              void *frame)
{
    return ssfl_dispatch(269u, a0, a1, a2, a3, a4, a5, frame);
}
KMOD_EXPORT_SYSCALL(269u, ssfl_direct_269);

static uint64_t ssfl_direct_270(uint64_t a0, uint64_t a1, uint64_t a2,
                              uint64_t a3, uint64_t a4, uint64_t a5,
                              void *frame)
{
    return ssfl_dispatch(270u, a0, a1, a2, a3, a4, a5, frame);
}
KMOD_EXPORT_SYSCALL(270u, ssfl_direct_270);

static uint64_t ssfl_direct_271(uint64_t a0, uint64_t a1, uint64_t a2,
                              uint64_t a3, uint64_t a4, uint64_t a5,
                              void *frame)
{
    return ssfl_dispatch(271u, a0, a1, a2, a3, a4, a5, frame);
}
KMOD_EXPORT_SYSCALL(271u, ssfl_direct_271);

static uint64_t ssfl_direct_272(uint64_t a0, uint64_t a1, uint64_t a2,
                              uint64_t a3, uint64_t a4, uint64_t a5,
                              void *frame)
{
    return ssfl_dispatch(272u, a0, a1, a2, a3, a4, a5, frame);
}
KMOD_EXPORT_SYSCALL(272u, ssfl_direct_272);

static uint64_t ssfl_direct_273(uint64_t a0, uint64_t a1, uint64_t a2,
                              uint64_t a3, uint64_t a4, uint64_t a5,
                              void *frame)
{
    return ssfl_dispatch(273u, a0, a1, a2, a3, a4, a5, frame);
}
KMOD_EXPORT_SYSCALL(273u, ssfl_direct_273);

static uint64_t ssfl_direct_274(uint64_t a0, uint64_t a1, uint64_t a2,
                              uint64_t a3, uint64_t a4, uint64_t a5,
                              void *frame)
{
    return ssfl_dispatch(274u, a0, a1, a2, a3, a4, a5, frame);
}
KMOD_EXPORT_SYSCALL(274u, ssfl_direct_274);

static uint64_t ssfl_direct_275(uint64_t a0, uint64_t a1, uint64_t a2,
                              uint64_t a3, uint64_t a4, uint64_t a5,
                              void *frame)
{
    return ssfl_dispatch(275u, a0, a1, a2, a3, a4, a5, frame);
}
KMOD_EXPORT_SYSCALL(275u, ssfl_direct_275);

static uint64_t ssfl_direct_276(uint64_t a0, uint64_t a1, uint64_t a2,
                              uint64_t a3, uint64_t a4, uint64_t a5,
                              void *frame)
{
    return ssfl_dispatch(276u, a0, a1, a2, a3, a4, a5, frame);
}
KMOD_EXPORT_SYSCALL(276u, ssfl_direct_276);

static uint64_t ssfl_direct_277(uint64_t a0, uint64_t a1, uint64_t a2,
                              uint64_t a3, uint64_t a4, uint64_t a5,
                              void *frame)
{
    return ssfl_dispatch(277u, a0, a1, a2, a3, a4, a5, frame);
}
KMOD_EXPORT_SYSCALL(277u, ssfl_direct_277);

static uint64_t ssfl_direct_278(uint64_t a0, uint64_t a1, uint64_t a2,
                              uint64_t a3, uint64_t a4, uint64_t a5,
                              void *frame)
{
    return ssfl_dispatch(278u, a0, a1, a2, a3, a4, a5, frame);
}
KMOD_EXPORT_SYSCALL(278u, ssfl_direct_278);

static uint64_t ssfl_direct_279(uint64_t a0, uint64_t a1, uint64_t a2,
                              uint64_t a3, uint64_t a4, uint64_t a5,
                              void *frame)
{
    return ssfl_dispatch(279u, a0, a1, a2, a3, a4, a5, frame);
}
KMOD_EXPORT_SYSCALL(279u, ssfl_direct_279);

static uint64_t ssfl_direct_280(uint64_t a0, uint64_t a1, uint64_t a2,
                              uint64_t a3, uint64_t a4, uint64_t a5,
                              void *frame)
{
    return ssfl_dispatch(280u, a0, a1, a2, a3, a4, a5, frame);
}
KMOD_EXPORT_SYSCALL(280u, ssfl_direct_280);

static uint64_t ssfl_direct_281(uint64_t a0, uint64_t a1, uint64_t a2,
                              uint64_t a3, uint64_t a4, uint64_t a5,
                              void *frame)
{
    return ssfl_dispatch(281u, a0, a1, a2, a3, a4, a5, frame);
}
KMOD_EXPORT_SYSCALL(281u, ssfl_direct_281);

static uint64_t ssfl_direct_282(uint64_t a0, uint64_t a1, uint64_t a2,
                              uint64_t a3, uint64_t a4, uint64_t a5,
                              void *frame)
{
    return ssfl_dispatch(282u, a0, a1, a2, a3, a4, a5, frame);
}
KMOD_EXPORT_SYSCALL(282u, ssfl_direct_282);

static uint64_t ssfl_direct_283(uint64_t a0, uint64_t a1, uint64_t a2,
                              uint64_t a3, uint64_t a4, uint64_t a5,
                              void *frame)
{
    return ssfl_dispatch(283u, a0, a1, a2, a3, a4, a5, frame);
}
KMOD_EXPORT_SYSCALL(283u, ssfl_direct_283);

static uint64_t ssfl_direct_284(uint64_t a0, uint64_t a1, uint64_t a2,
                              uint64_t a3, uint64_t a4, uint64_t a5,
                              void *frame)
{
    return ssfl_dispatch(284u, a0, a1, a2, a3, a4, a5, frame);
}
KMOD_EXPORT_SYSCALL(284u, ssfl_direct_284);

static uint64_t ssfl_direct_285(uint64_t a0, uint64_t a1, uint64_t a2,
                              uint64_t a3, uint64_t a4, uint64_t a5,
                              void *frame)
{
    return ssfl_dispatch(285u, a0, a1, a2, a3, a4, a5, frame);
}
KMOD_EXPORT_SYSCALL(285u, ssfl_direct_285);

static uint64_t ssfl_direct_286(uint64_t a0, uint64_t a1, uint64_t a2,
                              uint64_t a3, uint64_t a4, uint64_t a5,
                              void *frame)
{
    return ssfl_dispatch(286u, a0, a1, a2, a3, a4, a5, frame);
}
KMOD_EXPORT_SYSCALL(286u, ssfl_direct_286);

static uint64_t ssfl_direct_287(uint64_t a0, uint64_t a1, uint64_t a2,
                              uint64_t a3, uint64_t a4, uint64_t a5,
                              void *frame)
{
    return ssfl_dispatch(287u, a0, a1, a2, a3, a4, a5, frame);
}
KMOD_EXPORT_SYSCALL(287u, ssfl_direct_287);

static uint64_t ssfl_direct_288(uint64_t a0, uint64_t a1, uint64_t a2,
                              uint64_t a3, uint64_t a4, uint64_t a5,
                              void *frame)
{
    return ssfl_dispatch(288u, a0, a1, a2, a3, a4, a5, frame);
}
KMOD_EXPORT_SYSCALL(288u, ssfl_direct_288);

static uint64_t ssfl_direct_289(uint64_t a0, uint64_t a1, uint64_t a2,
                              uint64_t a3, uint64_t a4, uint64_t a5,
                              void *frame)
{
    return ssfl_dispatch(289u, a0, a1, a2, a3, a4, a5, frame);
}
KMOD_EXPORT_SYSCALL(289u, ssfl_direct_289);

static uint64_t ssfl_direct_290(uint64_t a0, uint64_t a1, uint64_t a2,
                              uint64_t a3, uint64_t a4, uint64_t a5,
                              void *frame)
{
    return ssfl_dispatch(290u, a0, a1, a2, a3, a4, a5, frame);
}
KMOD_EXPORT_SYSCALL(290u, ssfl_direct_290);

static uint64_t ssfl_direct_291(uint64_t a0, uint64_t a1, uint64_t a2,
                              uint64_t a3, uint64_t a4, uint64_t a5,
                              void *frame)
{
    return ssfl_dispatch(291u, a0, a1, a2, a3, a4, a5, frame);
}
KMOD_EXPORT_SYSCALL(291u, ssfl_direct_291);

static uint64_t ssfl_direct_292(uint64_t a0, uint64_t a1, uint64_t a2,
                              uint64_t a3, uint64_t a4, uint64_t a5,
                              void *frame)
{
    return ssfl_dispatch(292u, a0, a1, a2, a3, a4, a5, frame);
}
KMOD_EXPORT_SYSCALL(292u, ssfl_direct_292);

static uint64_t ssfl_direct_293(uint64_t a0, uint64_t a1, uint64_t a2,
                              uint64_t a3, uint64_t a4, uint64_t a5,
                              void *frame)
{
    return ssfl_dispatch(293u, a0, a1, a2, a3, a4, a5, frame);
}
KMOD_EXPORT_SYSCALL(293u, ssfl_direct_293);

static uint64_t ssfl_direct_294(uint64_t a0, uint64_t a1, uint64_t a2,
                              uint64_t a3, uint64_t a4, uint64_t a5,
                              void *frame)
{
    return ssfl_dispatch(294u, a0, a1, a2, a3, a4, a5, frame);
}
KMOD_EXPORT_SYSCALL(294u, ssfl_direct_294);

static uint64_t ssfl_direct_295(uint64_t a0, uint64_t a1, uint64_t a2,
                              uint64_t a3, uint64_t a4, uint64_t a5,
                              void *frame)
{
    return ssfl_dispatch(295u, a0, a1, a2, a3, a4, a5, frame);
}
KMOD_EXPORT_SYSCALL(295u, ssfl_direct_295);

static uint64_t ssfl_direct_296(uint64_t a0, uint64_t a1, uint64_t a2,
                              uint64_t a3, uint64_t a4, uint64_t a5,
                              void *frame)
{
    return ssfl_dispatch(296u, a0, a1, a2, a3, a4, a5, frame);
}
KMOD_EXPORT_SYSCALL(296u, ssfl_direct_296);

static uint64_t ssfl_direct_297(uint64_t a0, uint64_t a1, uint64_t a2,
                              uint64_t a3, uint64_t a4, uint64_t a5,
                              void *frame)
{
    return ssfl_dispatch(297u, a0, a1, a2, a3, a4, a5, frame);
}
KMOD_EXPORT_SYSCALL(297u, ssfl_direct_297);

static uint64_t ssfl_direct_298(uint64_t a0, uint64_t a1, uint64_t a2,
                              uint64_t a3, uint64_t a4, uint64_t a5,
                              void *frame)
{
    return ssfl_dispatch(298u, a0, a1, a2, a3, a4, a5, frame);
}
KMOD_EXPORT_SYSCALL(298u, ssfl_direct_298);

static uint64_t ssfl_direct_299(uint64_t a0, uint64_t a1, uint64_t a2,
                              uint64_t a3, uint64_t a4, uint64_t a5,
                              void *frame)
{
    return ssfl_dispatch(299u, a0, a1, a2, a3, a4, a5, frame);
}
KMOD_EXPORT_SYSCALL(299u, ssfl_direct_299);

static uint64_t ssfl_direct_300(uint64_t a0, uint64_t a1, uint64_t a2,
                              uint64_t a3, uint64_t a4, uint64_t a5,
                              void *frame)
{
    return ssfl_dispatch(300u, a0, a1, a2, a3, a4, a5, frame);
}
KMOD_EXPORT_SYSCALL(300u, ssfl_direct_300);

static uint64_t ssfl_direct_301(uint64_t a0, uint64_t a1, uint64_t a2,
                              uint64_t a3, uint64_t a4, uint64_t a5,
                              void *frame)
{
    return ssfl_dispatch(301u, a0, a1, a2, a3, a4, a5, frame);
}
KMOD_EXPORT_SYSCALL(301u, ssfl_direct_301);

static uint64_t ssfl_direct_302(uint64_t a0, uint64_t a1, uint64_t a2,
                              uint64_t a3, uint64_t a4, uint64_t a5,
                              void *frame)
{
    return ssfl_dispatch(302u, a0, a1, a2, a3, a4, a5, frame);
}
KMOD_EXPORT_SYSCALL(302u, ssfl_direct_302);

static uint64_t ssfl_direct_303(uint64_t a0, uint64_t a1, uint64_t a2,
                              uint64_t a3, uint64_t a4, uint64_t a5,
                              void *frame)
{
    return ssfl_dispatch(303u, a0, a1, a2, a3, a4, a5, frame);
}
KMOD_EXPORT_SYSCALL(303u, ssfl_direct_303);

static uint64_t ssfl_direct_304(uint64_t a0, uint64_t a1, uint64_t a2,
                              uint64_t a3, uint64_t a4, uint64_t a5,
                              void *frame)
{
    return ssfl_dispatch(304u, a0, a1, a2, a3, a4, a5, frame);
}
KMOD_EXPORT_SYSCALL(304u, ssfl_direct_304);

static uint64_t ssfl_direct_305(uint64_t a0, uint64_t a1, uint64_t a2,
                              uint64_t a3, uint64_t a4, uint64_t a5,
                              void *frame)
{
    return ssfl_dispatch(305u, a0, a1, a2, a3, a4, a5, frame);
}
KMOD_EXPORT_SYSCALL(305u, ssfl_direct_305);

static uint64_t ssfl_direct_306(uint64_t a0, uint64_t a1, uint64_t a2,
                              uint64_t a3, uint64_t a4, uint64_t a5,
                              void *frame)
{
    return ssfl_dispatch(306u, a0, a1, a2, a3, a4, a5, frame);
}
KMOD_EXPORT_SYSCALL(306u, ssfl_direct_306);

static uint64_t ssfl_direct_307(uint64_t a0, uint64_t a1, uint64_t a2,
                              uint64_t a3, uint64_t a4, uint64_t a5,
                              void *frame)
{
    return ssfl_dispatch(307u, a0, a1, a2, a3, a4, a5, frame);
}
KMOD_EXPORT_SYSCALL(307u, ssfl_direct_307);

static uint64_t ssfl_direct_308(uint64_t a0, uint64_t a1, uint64_t a2,
                              uint64_t a3, uint64_t a4, uint64_t a5,
                              void *frame)
{
    return ssfl_dispatch(308u, a0, a1, a2, a3, a4, a5, frame);
}
KMOD_EXPORT_SYSCALL(308u, ssfl_direct_308);

static uint64_t ssfl_direct_309(uint64_t a0, uint64_t a1, uint64_t a2,
                              uint64_t a3, uint64_t a4, uint64_t a5,
                              void *frame)
{
    return ssfl_dispatch(309u, a0, a1, a2, a3, a4, a5, frame);
}
KMOD_EXPORT_SYSCALL(309u, ssfl_direct_309);

static uint64_t ssfl_direct_310(uint64_t a0, uint64_t a1, uint64_t a2,
                              uint64_t a3, uint64_t a4, uint64_t a5,
                              void *frame)
{
    return ssfl_dispatch(310u, a0, a1, a2, a3, a4, a5, frame);
}
KMOD_EXPORT_SYSCALL(310u, ssfl_direct_310);

static uint64_t ssfl_direct_311(uint64_t a0, uint64_t a1, uint64_t a2,
                              uint64_t a3, uint64_t a4, uint64_t a5,
                              void *frame)
{
    return ssfl_dispatch(311u, a0, a1, a2, a3, a4, a5, frame);
}
KMOD_EXPORT_SYSCALL(311u, ssfl_direct_311);

static uint64_t ssfl_direct_312(uint64_t a0, uint64_t a1, uint64_t a2,
                              uint64_t a3, uint64_t a4, uint64_t a5,
                              void *frame)
{
    return ssfl_dispatch(312u, a0, a1, a2, a3, a4, a5, frame);
}
KMOD_EXPORT_SYSCALL(312u, ssfl_direct_312);

static uint64_t ssfl_direct_313(uint64_t a0, uint64_t a1, uint64_t a2,
                              uint64_t a3, uint64_t a4, uint64_t a5,
                              void *frame)
{
    return ssfl_dispatch(313u, a0, a1, a2, a3, a4, a5, frame);
}
KMOD_EXPORT_SYSCALL(313u, ssfl_direct_313);

static uint64_t ssfl_direct_314(uint64_t a0, uint64_t a1, uint64_t a2,
                              uint64_t a3, uint64_t a4, uint64_t a5,
                              void *frame)
{
    return ssfl_dispatch(314u, a0, a1, a2, a3, a4, a5, frame);
}
KMOD_EXPORT_SYSCALL(314u, ssfl_direct_314);

static uint64_t ssfl_direct_315(uint64_t a0, uint64_t a1, uint64_t a2,
                              uint64_t a3, uint64_t a4, uint64_t a5,
                              void *frame)
{
    return ssfl_dispatch(315u, a0, a1, a2, a3, a4, a5, frame);
}
KMOD_EXPORT_SYSCALL(315u, ssfl_direct_315);

static uint64_t ssfl_direct_316(uint64_t a0, uint64_t a1, uint64_t a2,
                              uint64_t a3, uint64_t a4, uint64_t a5,
                              void *frame)
{
    return ssfl_dispatch(316u, a0, a1, a2, a3, a4, a5, frame);
}
KMOD_EXPORT_SYSCALL(316u, ssfl_direct_316);

static uint64_t ssfl_direct_317(uint64_t a0, uint64_t a1, uint64_t a2,
                              uint64_t a3, uint64_t a4, uint64_t a5,
                              void *frame)
{
    return ssfl_dispatch(317u, a0, a1, a2, a3, a4, a5, frame);
}
KMOD_EXPORT_SYSCALL(317u, ssfl_direct_317);

static uint64_t ssfl_direct_318(uint64_t a0, uint64_t a1, uint64_t a2,
                              uint64_t a3, uint64_t a4, uint64_t a5,
                              void *frame)
{
    return ssfl_dispatch(318u, a0, a1, a2, a3, a4, a5, frame);
}
KMOD_EXPORT_SYSCALL(318u, ssfl_direct_318);

static uint64_t ssfl_direct_319(uint64_t a0, uint64_t a1, uint64_t a2,
                              uint64_t a3, uint64_t a4, uint64_t a5,
                              void *frame)
{
    return ssfl_dispatch(319u, a0, a1, a2, a3, a4, a5, frame);
}
KMOD_EXPORT_SYSCALL(319u, ssfl_direct_319);

static uint64_t ssfl_direct_320(uint64_t a0, uint64_t a1, uint64_t a2,
                              uint64_t a3, uint64_t a4, uint64_t a5,
                              void *frame)
{
    return ssfl_dispatch(320u, a0, a1, a2, a3, a4, a5, frame);
}
KMOD_EXPORT_SYSCALL(320u, ssfl_direct_320);

static uint64_t ssfl_direct_321(uint64_t a0, uint64_t a1, uint64_t a2,
                              uint64_t a3, uint64_t a4, uint64_t a5,
                              void *frame)
{
    return ssfl_dispatch(321u, a0, a1, a2, a3, a4, a5, frame);
}
KMOD_EXPORT_SYSCALL(321u, ssfl_direct_321);

static uint64_t ssfl_direct_322(uint64_t a0, uint64_t a1, uint64_t a2,
                              uint64_t a3, uint64_t a4, uint64_t a5,
                              void *frame)
{
    return ssfl_dispatch(322u, a0, a1, a2, a3, a4, a5, frame);
}
KMOD_EXPORT_SYSCALL(322u, ssfl_direct_322);

static uint64_t ssfl_direct_323(uint64_t a0, uint64_t a1, uint64_t a2,
                              uint64_t a3, uint64_t a4, uint64_t a5,
                              void *frame)
{
    return ssfl_dispatch(323u, a0, a1, a2, a3, a4, a5, frame);
}
KMOD_EXPORT_SYSCALL(323u, ssfl_direct_323);

static uint64_t ssfl_direct_324(uint64_t a0, uint64_t a1, uint64_t a2,
                              uint64_t a3, uint64_t a4, uint64_t a5,
                              void *frame)
{
    return ssfl_dispatch(324u, a0, a1, a2, a3, a4, a5, frame);
}
KMOD_EXPORT_SYSCALL(324u, ssfl_direct_324);

static uint64_t ssfl_direct_325(uint64_t a0, uint64_t a1, uint64_t a2,
                              uint64_t a3, uint64_t a4, uint64_t a5,
                              void *frame)
{
    return ssfl_dispatch(325u, a0, a1, a2, a3, a4, a5, frame);
}
KMOD_EXPORT_SYSCALL(325u, ssfl_direct_325);

static uint64_t ssfl_direct_326(uint64_t a0, uint64_t a1, uint64_t a2,
                              uint64_t a3, uint64_t a4, uint64_t a5,
                              void *frame)
{
    return ssfl_dispatch(326u, a0, a1, a2, a3, a4, a5, frame);
}
KMOD_EXPORT_SYSCALL(326u, ssfl_direct_326);

static uint64_t ssfl_direct_327(uint64_t a0, uint64_t a1, uint64_t a2,
                              uint64_t a3, uint64_t a4, uint64_t a5,
                              void *frame)
{
    return ssfl_dispatch(327u, a0, a1, a2, a3, a4, a5, frame);
}
KMOD_EXPORT_SYSCALL(327u, ssfl_direct_327);

static uint64_t ssfl_direct_328(uint64_t a0, uint64_t a1, uint64_t a2,
                              uint64_t a3, uint64_t a4, uint64_t a5,
                              void *frame)
{
    return ssfl_dispatch(328u, a0, a1, a2, a3, a4, a5, frame);
}
KMOD_EXPORT_SYSCALL(328u, ssfl_direct_328);

static uint64_t ssfl_direct_329(uint64_t a0, uint64_t a1, uint64_t a2,
                              uint64_t a3, uint64_t a4, uint64_t a5,
                              void *frame)
{
    return ssfl_dispatch(329u, a0, a1, a2, a3, a4, a5, frame);
}
KMOD_EXPORT_SYSCALL(329u, ssfl_direct_329);

static uint64_t ssfl_direct_330(uint64_t a0, uint64_t a1, uint64_t a2,
                              uint64_t a3, uint64_t a4, uint64_t a5,
                              void *frame)
{
    return ssfl_dispatch(330u, a0, a1, a2, a3, a4, a5, frame);
}
KMOD_EXPORT_SYSCALL(330u, ssfl_direct_330);

static uint64_t ssfl_direct_331(uint64_t a0, uint64_t a1, uint64_t a2,
                              uint64_t a3, uint64_t a4, uint64_t a5,
                              void *frame)
{
    return ssfl_dispatch(331u, a0, a1, a2, a3, a4, a5, frame);
}
KMOD_EXPORT_SYSCALL(331u, ssfl_direct_331);

static uint64_t ssfl_direct_332(uint64_t a0, uint64_t a1, uint64_t a2,
                              uint64_t a3, uint64_t a4, uint64_t a5,
                              void *frame)
{
    return ssfl_dispatch(332u, a0, a1, a2, a3, a4, a5, frame);
}
KMOD_EXPORT_SYSCALL(332u, ssfl_direct_332);

static uint64_t ssfl_direct_333(uint64_t a0, uint64_t a1, uint64_t a2,
                              uint64_t a3, uint64_t a4, uint64_t a5,
                              void *frame)
{
    return ssfl_dispatch(333u, a0, a1, a2, a3, a4, a5, frame);
}
KMOD_EXPORT_SYSCALL(333u, ssfl_direct_333);

static uint64_t ssfl_direct_334(uint64_t a0, uint64_t a1, uint64_t a2,
                              uint64_t a3, uint64_t a4, uint64_t a5,
                              void *frame)
{
    return ssfl_dispatch(334u, a0, a1, a2, a3, a4, a5, frame);
}
KMOD_EXPORT_SYSCALL(334u, ssfl_direct_334);

static uint64_t ssfl_direct_424(uint64_t a0, uint64_t a1, uint64_t a2,
                              uint64_t a3, uint64_t a4, uint64_t a5,
                              void *frame)
{
    return ssfl_dispatch(424u, a0, a1, a2, a3, a4, a5, frame);
}
KMOD_EXPORT_SYSCALL(424u, ssfl_direct_424);

static uint64_t ssfl_direct_425(uint64_t a0, uint64_t a1, uint64_t a2,
                              uint64_t a3, uint64_t a4, uint64_t a5,
                              void *frame)
{
    return ssfl_dispatch(425u, a0, a1, a2, a3, a4, a5, frame);
}
KMOD_EXPORT_SYSCALL(425u, ssfl_direct_425);

static uint64_t ssfl_direct_426(uint64_t a0, uint64_t a1, uint64_t a2,
                              uint64_t a3, uint64_t a4, uint64_t a5,
                              void *frame)
{
    return ssfl_dispatch(426u, a0, a1, a2, a3, a4, a5, frame);
}
KMOD_EXPORT_SYSCALL(426u, ssfl_direct_426);

static uint64_t ssfl_direct_427(uint64_t a0, uint64_t a1, uint64_t a2,
                              uint64_t a3, uint64_t a4, uint64_t a5,
                              void *frame)
{
    return ssfl_dispatch(427u, a0, a1, a2, a3, a4, a5, frame);
}
KMOD_EXPORT_SYSCALL(427u, ssfl_direct_427);

static uint64_t ssfl_direct_428(uint64_t a0, uint64_t a1, uint64_t a2,
                              uint64_t a3, uint64_t a4, uint64_t a5,
                              void *frame)
{
    return ssfl_dispatch(428u, a0, a1, a2, a3, a4, a5, frame);
}
KMOD_EXPORT_SYSCALL(428u, ssfl_direct_428);

static uint64_t ssfl_direct_429(uint64_t a0, uint64_t a1, uint64_t a2,
                              uint64_t a3, uint64_t a4, uint64_t a5,
                              void *frame)
{
    return ssfl_dispatch(429u, a0, a1, a2, a3, a4, a5, frame);
}
KMOD_EXPORT_SYSCALL(429u, ssfl_direct_429);

static uint64_t ssfl_direct_430(uint64_t a0, uint64_t a1, uint64_t a2,
                              uint64_t a3, uint64_t a4, uint64_t a5,
                              void *frame)
{
    return ssfl_dispatch(430u, a0, a1, a2, a3, a4, a5, frame);
}
KMOD_EXPORT_SYSCALL(430u, ssfl_direct_430);

static uint64_t ssfl_direct_431(uint64_t a0, uint64_t a1, uint64_t a2,
                              uint64_t a3, uint64_t a4, uint64_t a5,
                              void *frame)
{
    return ssfl_dispatch(431u, a0, a1, a2, a3, a4, a5, frame);
}
KMOD_EXPORT_SYSCALL(431u, ssfl_direct_431);

static uint64_t ssfl_direct_432(uint64_t a0, uint64_t a1, uint64_t a2,
                              uint64_t a3, uint64_t a4, uint64_t a5,
                              void *frame)
{
    return ssfl_dispatch(432u, a0, a1, a2, a3, a4, a5, frame);
}
KMOD_EXPORT_SYSCALL(432u, ssfl_direct_432);

static uint64_t ssfl_direct_433(uint64_t a0, uint64_t a1, uint64_t a2,
                              uint64_t a3, uint64_t a4, uint64_t a5,
                              void *frame)
{
    return ssfl_dispatch(433u, a0, a1, a2, a3, a4, a5, frame);
}
KMOD_EXPORT_SYSCALL(433u, ssfl_direct_433);

static uint64_t ssfl_direct_434(uint64_t a0, uint64_t a1, uint64_t a2,
                              uint64_t a3, uint64_t a4, uint64_t a5,
                              void *frame)
{
    return ssfl_dispatch(434u, a0, a1, a2, a3, a4, a5, frame);
}
KMOD_EXPORT_SYSCALL(434u, ssfl_direct_434);

static uint64_t ssfl_direct_435(uint64_t a0, uint64_t a1, uint64_t a2,
                              uint64_t a3, uint64_t a4, uint64_t a5,
                              void *frame)
{
    return ssfl_dispatch(435u, a0, a1, a2, a3, a4, a5, frame);
}
KMOD_EXPORT_SYSCALL(435u, ssfl_direct_435);

static uint64_t ssfl_direct_436(uint64_t a0, uint64_t a1, uint64_t a2,
                              uint64_t a3, uint64_t a4, uint64_t a5,
                              void *frame)
{
    return ssfl_dispatch(436u, a0, a1, a2, a3, a4, a5, frame);
}
KMOD_EXPORT_SYSCALL(436u, ssfl_direct_436);

static uint64_t ssfl_direct_437(uint64_t a0, uint64_t a1, uint64_t a2,
                              uint64_t a3, uint64_t a4, uint64_t a5,
                              void *frame)
{
    return ssfl_dispatch(437u, a0, a1, a2, a3, a4, a5, frame);
}
KMOD_EXPORT_SYSCALL(437u, ssfl_direct_437);

static uint64_t ssfl_direct_438(uint64_t a0, uint64_t a1, uint64_t a2,
                              uint64_t a3, uint64_t a4, uint64_t a5,
                              void *frame)
{
    return ssfl_dispatch(438u, a0, a1, a2, a3, a4, a5, frame);
}
KMOD_EXPORT_SYSCALL(438u, ssfl_direct_438);

static uint64_t ssfl_direct_439(uint64_t a0, uint64_t a1, uint64_t a2,
                              uint64_t a3, uint64_t a4, uint64_t a5,
                              void *frame)
{
    return ssfl_dispatch(439u, a0, a1, a2, a3, a4, a5, frame);
}
KMOD_EXPORT_SYSCALL(439u, ssfl_direct_439);

static uint64_t ssfl_direct_440(uint64_t a0, uint64_t a1, uint64_t a2,
                              uint64_t a3, uint64_t a4, uint64_t a5,
                              void *frame)
{
    return ssfl_dispatch(440u, a0, a1, a2, a3, a4, a5, frame);
}
KMOD_EXPORT_SYSCALL(440u, ssfl_direct_440);

static uint64_t ssfl_direct_441(uint64_t a0, uint64_t a1, uint64_t a2,
                              uint64_t a3, uint64_t a4, uint64_t a5,
                              void *frame)
{
    return ssfl_dispatch(441u, a0, a1, a2, a3, a4, a5, frame);
}
KMOD_EXPORT_SYSCALL(441u, ssfl_direct_441);

static uint64_t ssfl_direct_442(uint64_t a0, uint64_t a1, uint64_t a2,
                              uint64_t a3, uint64_t a4, uint64_t a5,
                              void *frame)
{
    return ssfl_dispatch(442u, a0, a1, a2, a3, a4, a5, frame);
}
KMOD_EXPORT_SYSCALL(442u, ssfl_direct_442);

static uint64_t ssfl_direct_443(uint64_t a0, uint64_t a1, uint64_t a2,
                              uint64_t a3, uint64_t a4, uint64_t a5,
                              void *frame)
{
    return ssfl_dispatch(443u, a0, a1, a2, a3, a4, a5, frame);
}
KMOD_EXPORT_SYSCALL(443u, ssfl_direct_443);

static uint64_t ssfl_direct_444(uint64_t a0, uint64_t a1, uint64_t a2,
                              uint64_t a3, uint64_t a4, uint64_t a5,
                              void *frame)
{
    return ssfl_dispatch(444u, a0, a1, a2, a3, a4, a5, frame);
}
KMOD_EXPORT_SYSCALL(444u, ssfl_direct_444);

static uint64_t ssfl_direct_445(uint64_t a0, uint64_t a1, uint64_t a2,
                              uint64_t a3, uint64_t a4, uint64_t a5,
                              void *frame)
{
    return ssfl_dispatch(445u, a0, a1, a2, a3, a4, a5, frame);
}
KMOD_EXPORT_SYSCALL(445u, ssfl_direct_445);

static uint64_t ssfl_direct_446(uint64_t a0, uint64_t a1, uint64_t a2,
                              uint64_t a3, uint64_t a4, uint64_t a5,
                              void *frame)
{
    return ssfl_dispatch(446u, a0, a1, a2, a3, a4, a5, frame);
}
KMOD_EXPORT_SYSCALL(446u, ssfl_direct_446);

static uint64_t ssfl_direct_447(uint64_t a0, uint64_t a1, uint64_t a2,
                              uint64_t a3, uint64_t a4, uint64_t a5,
                              void *frame)
{
    return ssfl_dispatch(447u, a0, a1, a2, a3, a4, a5, frame);
}
KMOD_EXPORT_SYSCALL(447u, ssfl_direct_447);

static uint64_t ssfl_direct_448(uint64_t a0, uint64_t a1, uint64_t a2,
                              uint64_t a3, uint64_t a4, uint64_t a5,
                              void *frame)
{
    return ssfl_dispatch(448u, a0, a1, a2, a3, a4, a5, frame);
}
KMOD_EXPORT_SYSCALL(448u, ssfl_direct_448);

static uint64_t ssfl_direct_449(uint64_t a0, uint64_t a1, uint64_t a2,
                              uint64_t a3, uint64_t a4, uint64_t a5,
                              void *frame)
{
    return ssfl_dispatch(449u, a0, a1, a2, a3, a4, a5, frame);
}
KMOD_EXPORT_SYSCALL(449u, ssfl_direct_449);

static uint64_t ssfl_direct_450(uint64_t a0, uint64_t a1, uint64_t a2,
                              uint64_t a3, uint64_t a4, uint64_t a5,
                              void *frame)
{
    return ssfl_dispatch(450u, a0, a1, a2, a3, a4, a5, frame);
}
KMOD_EXPORT_SYSCALL(450u, ssfl_direct_450);

static uint64_t ssfl_direct_451(uint64_t a0, uint64_t a1, uint64_t a2,
                              uint64_t a3, uint64_t a4, uint64_t a5,
                              void *frame)
{
    return ssfl_dispatch(451u, a0, a1, a2, a3, a4, a5, frame);
}
KMOD_EXPORT_SYSCALL(451u, ssfl_direct_451);

static uint64_t ssfl_direct_452(uint64_t a0, uint64_t a1, uint64_t a2,
                              uint64_t a3, uint64_t a4, uint64_t a5,
                              void *frame)
{
    return ssfl_dispatch(452u, a0, a1, a2, a3, a4, a5, frame);
}
KMOD_EXPORT_SYSCALL(452u, ssfl_direct_452);

static uint64_t ssfl_direct_453(uint64_t a0, uint64_t a1, uint64_t a2,
                              uint64_t a3, uint64_t a4, uint64_t a5,
                              void *frame)
{
    return ssfl_dispatch(453u, a0, a1, a2, a3, a4, a5, frame);
}
KMOD_EXPORT_SYSCALL(453u, ssfl_direct_453);

static uint64_t ssfl_direct_454(uint64_t a0, uint64_t a1, uint64_t a2,
                              uint64_t a3, uint64_t a4, uint64_t a5,
                              void *frame)
{
    return ssfl_dispatch(454u, a0, a1, a2, a3, a4, a5, frame);
}
KMOD_EXPORT_SYSCALL(454u, ssfl_direct_454);

static uint64_t ssfl_direct_455(uint64_t a0, uint64_t a1, uint64_t a2,
                              uint64_t a3, uint64_t a4, uint64_t a5,
                              void *frame)
{
    return ssfl_dispatch(455u, a0, a1, a2, a3, a4, a5, frame);
}
KMOD_EXPORT_SYSCALL(455u, ssfl_direct_455);

static uint64_t ssfl_direct_456(uint64_t a0, uint64_t a1, uint64_t a2,
                              uint64_t a3, uint64_t a4, uint64_t a5,
                              void *frame)
{
    return ssfl_dispatch(456u, a0, a1, a2, a3, a4, a5, frame);
}
KMOD_EXPORT_SYSCALL(456u, ssfl_direct_456);

static uint64_t ssfl_direct_457(uint64_t a0, uint64_t a1, uint64_t a2,
                              uint64_t a3, uint64_t a4, uint64_t a5,
                              void *frame)
{
    return ssfl_dispatch(457u, a0, a1, a2, a3, a4, a5, frame);
}
KMOD_EXPORT_SYSCALL(457u, ssfl_direct_457);

static uint64_t ssfl_direct_458(uint64_t a0, uint64_t a1, uint64_t a2,
                              uint64_t a3, uint64_t a4, uint64_t a5,
                              void *frame)
{
    return ssfl_dispatch(458u, a0, a1, a2, a3, a4, a5, frame);
}
KMOD_EXPORT_SYSCALL(458u, ssfl_direct_458);

static uint64_t ssfl_direct_459(uint64_t a0, uint64_t a1, uint64_t a2,
                              uint64_t a3, uint64_t a4, uint64_t a5,
                              void *frame)
{
    return ssfl_dispatch(459u, a0, a1, a2, a3, a4, a5, frame);
}
KMOD_EXPORT_SYSCALL(459u, ssfl_direct_459);

static uint64_t ssfl_direct_460(uint64_t a0, uint64_t a1, uint64_t a2,
                              uint64_t a3, uint64_t a4, uint64_t a5,
                              void *frame)
{
    return ssfl_dispatch(460u, a0, a1, a2, a3, a4, a5, frame);
}
KMOD_EXPORT_SYSCALL(460u, ssfl_direct_460);

static uint64_t ssfl_direct_461(uint64_t a0, uint64_t a1, uint64_t a2,
                              uint64_t a3, uint64_t a4, uint64_t a5,
                              void *frame)
{
    return ssfl_dispatch(461u, a0, a1, a2, a3, a4, a5, frame);
}
KMOD_EXPORT_SYSCALL(461u, ssfl_direct_461);

