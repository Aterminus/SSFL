// SPDX-FileCopyrightText: 2026 Yo-yo-ooo
// SPDX-License-Identifier: MIT
/* SSFL 的 eco=1 系统调用表行：g_ssfl_eco_table[nr] 直接指向对应 Linux
 * 调用号的处理入口，由 mod_init 交给 KmodEcoRegisterTable 复制进内核全局
 * 二维表 g_eco_syscall_table[1][nr]。这里只保留表数据，不再注册动态槽。 */
#include <kmod/kmod_abi.h>
#include "ssfl_internal.h"

extern "C" uint64_t ssfl_eco_entry_0(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_1(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_2(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_3(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_4(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_5(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_6(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_7(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_8(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_9(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_10(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_11(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_12(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_13(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_14(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_15(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_16(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_17(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_18(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_19(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_20(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_21(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_22(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_23(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_24(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_25(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_26(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_27(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_28(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_29(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_30(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_31(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_32(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_33(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_34(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_35(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_36(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_37(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_38(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_39(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_40(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_41(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_42(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_43(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_44(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_45(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_46(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_47(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_48(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_49(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_50(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_51(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_52(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_53(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_54(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_55(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_56(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_57(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_58(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_59(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_60(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_61(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_62(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_63(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_64(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_65(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_66(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_67(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_68(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_69(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_70(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_71(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_72(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_73(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_74(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_75(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_76(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_77(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_78(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_79(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_80(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_81(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_82(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_83(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_84(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_85(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_86(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_87(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_88(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_89(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_90(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_91(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_92(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_93(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_94(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_95(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_96(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_97(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_98(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_99(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_100(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_101(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_102(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_103(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_104(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_105(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_106(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_107(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_108(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_109(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_110(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_111(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_112(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_113(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_114(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_115(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_116(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_117(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_118(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_119(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_120(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_121(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_122(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_123(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_124(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_125(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_126(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_127(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_128(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_129(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_130(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_131(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_132(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_133(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_134(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_135(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_136(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_137(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_138(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_139(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_140(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_141(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_142(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_143(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_144(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_145(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_146(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_147(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_148(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_149(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_150(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_151(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_152(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_153(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_154(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_155(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_156(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_157(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_158(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_159(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_160(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_161(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_162(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_163(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_164(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_165(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_166(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_167(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_168(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_169(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_170(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_171(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_172(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_173(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_174(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_175(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_176(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_177(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_178(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_179(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_180(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_181(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_182(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_183(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_184(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_185(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_186(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_187(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_188(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_189(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_190(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_191(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_192(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_193(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_194(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_195(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_196(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_197(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_198(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_199(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_200(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_201(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_202(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_203(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_204(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_205(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_206(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_207(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_208(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_209(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_210(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_211(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_212(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_213(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_214(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_215(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_216(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_217(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_218(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_219(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_220(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_221(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_222(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_223(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_224(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_225(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_226(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_227(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_228(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_229(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_230(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_231(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_232(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_233(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_234(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_235(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_236(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_237(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_238(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_239(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_240(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_241(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_242(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_243(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_244(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_245(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_246(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_247(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_248(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_249(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_250(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_251(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_252(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_253(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_254(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_255(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_256(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_257(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_258(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_259(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_260(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_261(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_262(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_263(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_264(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_265(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_266(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_267(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_268(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_269(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_270(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_271(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_272(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_273(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_274(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_275(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_276(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_277(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_278(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_279(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_280(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_281(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_282(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_283(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_284(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_285(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_286(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_287(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_288(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_289(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_290(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_291(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_292(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_293(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_294(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_295(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_296(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_297(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_298(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_299(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_300(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_301(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_302(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_303(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_304(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_305(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_306(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_307(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_308(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_309(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_310(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_311(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_312(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_313(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_314(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_315(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_316(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_317(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_318(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_319(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_320(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_321(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_322(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_323(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_324(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_325(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_326(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_327(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_328(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_329(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_330(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_331(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_332(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_333(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_334(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_335(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_424(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_425(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_426(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_427(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_428(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_429(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_430(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_431(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_432(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_433(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_434(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_435(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_436(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_437(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_438(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_439(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_440(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_441(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_442(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_443(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_444(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_445(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_446(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_447(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_448(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_449(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_450(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_451(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_452(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_453(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_454(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_455(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_456(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_457(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_458(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_459(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_460(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);
extern "C" uint64_t ssfl_eco_entry_461(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void *);

extern "C" const uint32_t g_ssfl_eco_count = 374u;

kmod_syscall_fn g_ssfl_eco_table[KMOD_ECO_SYSCALL_MAX] = {
    ssfl_eco_entry_0, /* 0 SSFL_NR_read */
    ssfl_eco_entry_1, /* 1 SSFL_NR_write */
    ssfl_eco_entry_2, /* 2 SSFL_NR_open */
    ssfl_eco_entry_3, /* 3 SSFL_NR_close */
    ssfl_eco_entry_4, /* 4 SSFL_NR_stat */
    ssfl_eco_entry_5, /* 5 SSFL_NR_fstat */
    ssfl_eco_entry_6, /* 6 SSFL_NR_lstat */
    ssfl_eco_entry_7, /* 7 SSFL_NR_poll */
    ssfl_eco_entry_8, /* 8 SSFL_NR_lseek */
    ssfl_eco_entry_9, /* 9 SSFL_NR_mmap */
    ssfl_eco_entry_10, /* 10 SSFL_NR_mprotect */
    ssfl_eco_entry_11, /* 11 SSFL_NR_munmap */
    ssfl_eco_entry_12, /* 12 SSFL_NR_brk */
    ssfl_eco_entry_13, /* 13 SSFL_NR_rt_sigaction */
    ssfl_eco_entry_14, /* 14 SSFL_NR_rt_sigprocmask */
    ssfl_eco_entry_15, /* 15 SSFL_NR_rt_sigreturn */
    ssfl_eco_entry_16, /* 16 SSFL_NR_ioctl */
    ssfl_eco_entry_17, /* 17 SSFL_NR_pread64 */
    ssfl_eco_entry_18, /* 18 SSFL_NR_pwrite64 */
    ssfl_eco_entry_19, /* 19 SSFL_NR_readv */
    ssfl_eco_entry_20, /* 20 SSFL_NR_writev */
    ssfl_eco_entry_21, /* 21 SSFL_NR_access */
    ssfl_eco_entry_22, /* 22 SSFL_NR_pipe */
    ssfl_eco_entry_23, /* 23 SSFL_NR_select */
    ssfl_eco_entry_24, /* 24 SSFL_NR_sched_yield */
    ssfl_eco_entry_25, /* 25 SSFL_NR_mremap */
    ssfl_eco_entry_26, /* 26 SSFL_NR_msync */
    ssfl_eco_entry_27, /* 27 SSFL_NR_mincore */
    ssfl_eco_entry_28, /* 28 SSFL_NR_madvise */
    ssfl_eco_entry_29, /* 29 SSFL_NR_shmget */
    ssfl_eco_entry_30, /* 30 SSFL_NR_shmat */
    ssfl_eco_entry_31, /* 31 SSFL_NR_shmctl */
    ssfl_eco_entry_32, /* 32 SSFL_NR_dup */
    ssfl_eco_entry_33, /* 33 SSFL_NR_dup2 */
    ssfl_eco_entry_34, /* 34 SSFL_NR_pause */
    ssfl_eco_entry_35, /* 35 SSFL_NR_nanosleep */
    ssfl_eco_entry_36, /* 36 SSFL_NR_getitimer */
    ssfl_eco_entry_37, /* 37 SSFL_NR_alarm */
    ssfl_eco_entry_38, /* 38 SSFL_NR_setitimer */
    ssfl_eco_entry_39, /* 39 SSFL_NR_getpid */
    ssfl_eco_entry_40, /* 40 SSFL_NR_sendfile */
    ssfl_eco_entry_41, /* 41 SSFL_NR_socket */
    ssfl_eco_entry_42, /* 42 SSFL_NR_connect */
    ssfl_eco_entry_43, /* 43 SSFL_NR_accept */
    ssfl_eco_entry_44, /* 44 SSFL_NR_sendto */
    ssfl_eco_entry_45, /* 45 SSFL_NR_recvfrom */
    ssfl_eco_entry_46, /* 46 SSFL_NR_sendmsg */
    ssfl_eco_entry_47, /* 47 SSFL_NR_recvmsg */
    ssfl_eco_entry_48, /* 48 SSFL_NR_shutdown */
    ssfl_eco_entry_49, /* 49 SSFL_NR_bind */
    ssfl_eco_entry_50, /* 50 SSFL_NR_listen */
    ssfl_eco_entry_51, /* 51 SSFL_NR_getsockname */
    ssfl_eco_entry_52, /* 52 SSFL_NR_getpeername */
    ssfl_eco_entry_53, /* 53 SSFL_NR_socketpair */
    ssfl_eco_entry_54, /* 54 SSFL_NR_setsockopt */
    ssfl_eco_entry_55, /* 55 SSFL_NR_getsockopt */
    ssfl_eco_entry_56, /* 56 SSFL_NR_clone */
    ssfl_eco_entry_57, /* 57 SSFL_NR_fork */
    ssfl_eco_entry_58, /* 58 SSFL_NR_vfork */
    ssfl_eco_entry_59, /* 59 SSFL_NR_execve */
    ssfl_eco_entry_60, /* 60 SSFL_NR_exit */
    ssfl_eco_entry_61, /* 61 SSFL_NR_wait4 */
    ssfl_eco_entry_62, /* 62 SSFL_NR_kill */
    ssfl_eco_entry_63, /* 63 SSFL_NR_uname */
    ssfl_eco_entry_64, /* 64 SSFL_NR_semget */
    ssfl_eco_entry_65, /* 65 SSFL_NR_semop */
    ssfl_eco_entry_66, /* 66 SSFL_NR_semctl */
    ssfl_eco_entry_67, /* 67 SSFL_NR_shmdt */
    ssfl_eco_entry_68, /* 68 SSFL_NR_msgget */
    ssfl_eco_entry_69, /* 69 SSFL_NR_msgsnd */
    ssfl_eco_entry_70, /* 70 SSFL_NR_msgrcv */
    ssfl_eco_entry_71, /* 71 SSFL_NR_msgctl */
    ssfl_eco_entry_72, /* 72 SSFL_NR_fcntl */
    ssfl_eco_entry_73, /* 73 SSFL_NR_flock */
    ssfl_eco_entry_74, /* 74 SSFL_NR_fsync */
    ssfl_eco_entry_75, /* 75 SSFL_NR_fdatasync */
    ssfl_eco_entry_76, /* 76 SSFL_NR_truncate */
    ssfl_eco_entry_77, /* 77 SSFL_NR_ftruncate */
    ssfl_eco_entry_78, /* 78 SSFL_NR_getdents */
    ssfl_eco_entry_79, /* 79 SSFL_NR_getcwd */
    ssfl_eco_entry_80, /* 80 SSFL_NR_chdir */
    ssfl_eco_entry_81, /* 81 SSFL_NR_fchdir */
    ssfl_eco_entry_82, /* 82 SSFL_NR_rename */
    ssfl_eco_entry_83, /* 83 SSFL_NR_mkdir */
    ssfl_eco_entry_84, /* 84 SSFL_NR_rmdir */
    ssfl_eco_entry_85, /* 85 SSFL_NR_creat */
    ssfl_eco_entry_86, /* 86 SSFL_NR_link */
    ssfl_eco_entry_87, /* 87 SSFL_NR_unlink */
    ssfl_eco_entry_88, /* 88 SSFL_NR_symlink */
    ssfl_eco_entry_89, /* 89 SSFL_NR_readlink */
    ssfl_eco_entry_90, /* 90 SSFL_NR_chmod */
    ssfl_eco_entry_91, /* 91 SSFL_NR_fchmod */
    ssfl_eco_entry_92, /* 92 SSFL_NR_chown */
    ssfl_eco_entry_93, /* 93 SSFL_NR_fchown */
    ssfl_eco_entry_94, /* 94 SSFL_NR_lchown */
    ssfl_eco_entry_95, /* 95 SSFL_NR_umask */
    ssfl_eco_entry_96, /* 96 SSFL_NR_gettimeofday */
    ssfl_eco_entry_97, /* 97 SSFL_NR_getrlimit */
    ssfl_eco_entry_98, /* 98 SSFL_NR_getrusage */
    ssfl_eco_entry_99, /* 99 SSFL_NR_sysinfo */
    ssfl_eco_entry_100, /* 100 SSFL_NR_times */
    ssfl_eco_entry_101, /* 101 SSFL_NR_ptrace */
    ssfl_eco_entry_102, /* 102 SSFL_NR_getuid */
    ssfl_eco_entry_103, /* 103 SSFL_NR_syslog */
    ssfl_eco_entry_104, /* 104 SSFL_NR_getgid */
    ssfl_eco_entry_105, /* 105 SSFL_NR_setuid */
    ssfl_eco_entry_106, /* 106 SSFL_NR_setgid */
    ssfl_eco_entry_107, /* 107 SSFL_NR_geteuid */
    ssfl_eco_entry_108, /* 108 SSFL_NR_getegid */
    ssfl_eco_entry_109, /* 109 SSFL_NR_setpgid */
    ssfl_eco_entry_110, /* 110 SSFL_NR_getppid */
    ssfl_eco_entry_111, /* 111 SSFL_NR_getpgrp */
    ssfl_eco_entry_112, /* 112 SSFL_NR_setsid */
    ssfl_eco_entry_113, /* 113 SSFL_NR_setreuid */
    ssfl_eco_entry_114, /* 114 SSFL_NR_setregid */
    ssfl_eco_entry_115, /* 115 SSFL_NR_getgroups */
    ssfl_eco_entry_116, /* 116 SSFL_NR_setgroups */
    ssfl_eco_entry_117, /* 117 SSFL_NR_setresuid */
    ssfl_eco_entry_118, /* 118 SSFL_NR_getresuid */
    ssfl_eco_entry_119, /* 119 SSFL_NR_setresgid */
    ssfl_eco_entry_120, /* 120 SSFL_NR_getresgid */
    ssfl_eco_entry_121, /* 121 SSFL_NR_getpgid */
    ssfl_eco_entry_122, /* 122 SSFL_NR_setfsuid */
    ssfl_eco_entry_123, /* 123 SSFL_NR_setfsgid */
    ssfl_eco_entry_124, /* 124 SSFL_NR_getsid */
    ssfl_eco_entry_125, /* 125 SSFL_NR_capget */
    ssfl_eco_entry_126, /* 126 SSFL_NR_capset */
    ssfl_eco_entry_127, /* 127 SSFL_NR_rt_sigpending */
    ssfl_eco_entry_128, /* 128 SSFL_NR_rt_sigtimedwait */
    ssfl_eco_entry_129, /* 129 SSFL_NR_rt_sigqueueinfo */
    ssfl_eco_entry_130, /* 130 SSFL_NR_rt_sigsuspend */
    ssfl_eco_entry_131, /* 131 SSFL_NR_sigaltstack */
    ssfl_eco_entry_132, /* 132 SSFL_NR_utime */
    ssfl_eco_entry_133, /* 133 SSFL_NR_mknod */
    ssfl_eco_entry_134, /* 134 SSFL_NR_uselib */
    ssfl_eco_entry_135, /* 135 SSFL_NR_personality */
    ssfl_eco_entry_136, /* 136 SSFL_NR_ustat */
    ssfl_eco_entry_137, /* 137 SSFL_NR_statfs */
    ssfl_eco_entry_138, /* 138 SSFL_NR_fstatfs */
    ssfl_eco_entry_139, /* 139 SSFL_NR_sysfs */
    ssfl_eco_entry_140, /* 140 SSFL_NR_getpriority */
    ssfl_eco_entry_141, /* 141 SSFL_NR_setpriority */
    ssfl_eco_entry_142, /* 142 SSFL_NR_sched_setparam */
    ssfl_eco_entry_143, /* 143 SSFL_NR_sched_getparam */
    ssfl_eco_entry_144, /* 144 SSFL_NR_sched_setscheduler */
    ssfl_eco_entry_145, /* 145 SSFL_NR_sched_getscheduler */
    ssfl_eco_entry_146, /* 146 SSFL_NR_sched_get_priority_max */
    ssfl_eco_entry_147, /* 147 SSFL_NR_sched_get_priority_min */
    ssfl_eco_entry_148, /* 148 SSFL_NR_sched_rr_get_interval */
    ssfl_eco_entry_149, /* 149 SSFL_NR_mlock */
    ssfl_eco_entry_150, /* 150 SSFL_NR_munlock */
    ssfl_eco_entry_151, /* 151 SSFL_NR_mlockall */
    ssfl_eco_entry_152, /* 152 SSFL_NR_munlockall */
    ssfl_eco_entry_153, /* 153 SSFL_NR_vhangup */
    ssfl_eco_entry_154, /* 154 SSFL_NR_modify_ldt */
    ssfl_eco_entry_155, /* 155 SSFL_NR_pivot_root */
    ssfl_eco_entry_156, /* 156 SSFL_NR__sysctl */
    ssfl_eco_entry_157, /* 157 SSFL_NR_prctl */
    ssfl_eco_entry_158, /* 158 SSFL_NR_arch_prctl */
    ssfl_eco_entry_159, /* 159 SSFL_NR_adjtimex */
    ssfl_eco_entry_160, /* 160 SSFL_NR_setrlimit */
    ssfl_eco_entry_161, /* 161 SSFL_NR_chroot */
    ssfl_eco_entry_162, /* 162 SSFL_NR_sync */
    ssfl_eco_entry_163, /* 163 SSFL_NR_acct */
    ssfl_eco_entry_164, /* 164 SSFL_NR_settimeofday */
    ssfl_eco_entry_165, /* 165 SSFL_NR_mount */
    ssfl_eco_entry_166, /* 166 SSFL_NR_umount2 */
    ssfl_eco_entry_167, /* 167 SSFL_NR_swapon */
    ssfl_eco_entry_168, /* 168 SSFL_NR_swapoff */
    ssfl_eco_entry_169, /* 169 SSFL_NR_reboot */
    ssfl_eco_entry_170, /* 170 SSFL_NR_sethostname */
    ssfl_eco_entry_171, /* 171 SSFL_NR_setdomainname */
    ssfl_eco_entry_172, /* 172 SSFL_NR_iopl */
    ssfl_eco_entry_173, /* 173 SSFL_NR_ioperm */
    ssfl_eco_entry_174, /* 174 SSFL_NR_create_module */
    ssfl_eco_entry_175, /* 175 SSFL_NR_init_module */
    ssfl_eco_entry_176, /* 176 SSFL_NR_delete_module */
    ssfl_eco_entry_177, /* 177 SSFL_NR_get_kernel_syms */
    ssfl_eco_entry_178, /* 178 SSFL_NR_query_module */
    ssfl_eco_entry_179, /* 179 SSFL_NR_quotactl */
    ssfl_eco_entry_180, /* 180 SSFL_NR_nfsservctl */
    ssfl_eco_entry_181, /* 181 SSFL_NR_getpmsg */
    ssfl_eco_entry_182, /* 182 SSFL_NR_putpmsg */
    ssfl_eco_entry_183, /* 183 SSFL_NR_afs_syscall */
    ssfl_eco_entry_184, /* 184 SSFL_NR_tuxcall */
    ssfl_eco_entry_185, /* 185 SSFL_NR_security */
    ssfl_eco_entry_186, /* 186 SSFL_NR_gettid */
    ssfl_eco_entry_187, /* 187 SSFL_NR_readahead */
    ssfl_eco_entry_188, /* 188 SSFL_NR_setxattr */
    ssfl_eco_entry_189, /* 189 SSFL_NR_lsetxattr */
    ssfl_eco_entry_190, /* 190 SSFL_NR_fsetxattr */
    ssfl_eco_entry_191, /* 191 SSFL_NR_getxattr */
    ssfl_eco_entry_192, /* 192 SSFL_NR_lgetxattr */
    ssfl_eco_entry_193, /* 193 SSFL_NR_fgetxattr */
    ssfl_eco_entry_194, /* 194 SSFL_NR_listxattr */
    ssfl_eco_entry_195, /* 195 SSFL_NR_llistxattr */
    ssfl_eco_entry_196, /* 196 SSFL_NR_flistxattr */
    ssfl_eco_entry_197, /* 197 SSFL_NR_removexattr */
    ssfl_eco_entry_198, /* 198 SSFL_NR_lremovexattr */
    ssfl_eco_entry_199, /* 199 SSFL_NR_fremovexattr */
    ssfl_eco_entry_200, /* 200 SSFL_NR_tkill */
    ssfl_eco_entry_201, /* 201 SSFL_NR_time */
    ssfl_eco_entry_202, /* 202 SSFL_NR_futex */
    ssfl_eco_entry_203, /* 203 SSFL_NR_sched_setaffinity */
    ssfl_eco_entry_204, /* 204 SSFL_NR_sched_getaffinity */
    ssfl_eco_entry_205, /* 205 SSFL_NR_set_thread_area */
    ssfl_eco_entry_206, /* 206 SSFL_NR_io_setup */
    ssfl_eco_entry_207, /* 207 SSFL_NR_io_destroy */
    ssfl_eco_entry_208, /* 208 SSFL_NR_io_getevents */
    ssfl_eco_entry_209, /* 209 SSFL_NR_io_submit */
    ssfl_eco_entry_210, /* 210 SSFL_NR_io_cancel */
    ssfl_eco_entry_211, /* 211 SSFL_NR_get_thread_area */
    ssfl_eco_entry_212, /* 212 SSFL_NR_lookup_dcookie */
    ssfl_eco_entry_213, /* 213 SSFL_NR_epoll_create */
    ssfl_eco_entry_214, /* 214 SSFL_NR_epoll_ctl_old */
    ssfl_eco_entry_215, /* 215 SSFL_NR_epoll_wait_old */
    ssfl_eco_entry_216, /* 216 SSFL_NR_remap_file_pages */
    ssfl_eco_entry_217, /* 217 SSFL_NR_getdents64 */
    ssfl_eco_entry_218, /* 218 SSFL_NR_set_tid_address */
    ssfl_eco_entry_219, /* 219 SSFL_NR_restart_syscall */
    ssfl_eco_entry_220, /* 220 SSFL_NR_semtimedop */
    ssfl_eco_entry_221, /* 221 SSFL_NR_fadvise64 */
    ssfl_eco_entry_222, /* 222 SSFL_NR_timer_create */
    ssfl_eco_entry_223, /* 223 SSFL_NR_timer_settime */
    ssfl_eco_entry_224, /* 224 SSFL_NR_timer_gettime */
    ssfl_eco_entry_225, /* 225 SSFL_NR_timer_getoverrun */
    ssfl_eco_entry_226, /* 226 SSFL_NR_timer_delete */
    ssfl_eco_entry_227, /* 227 SSFL_NR_clock_settime */
    ssfl_eco_entry_228, /* 228 SSFL_NR_clock_gettime */
    ssfl_eco_entry_229, /* 229 SSFL_NR_clock_getres */
    ssfl_eco_entry_230, /* 230 SSFL_NR_clock_nanosleep */
    ssfl_eco_entry_231, /* 231 SSFL_NR_exit_group */
    ssfl_eco_entry_232, /* 232 SSFL_NR_epoll_wait */
    ssfl_eco_entry_233, /* 233 SSFL_NR_epoll_ctl */
    ssfl_eco_entry_234, /* 234 SSFL_NR_tgkill */
    ssfl_eco_entry_235, /* 235 SSFL_NR_utimes */
    ssfl_eco_entry_236, /* 236 SSFL_NR_vserver */
    ssfl_eco_entry_237, /* 237 SSFL_NR_mbind */
    ssfl_eco_entry_238, /* 238 SSFL_NR_set_mempolicy */
    ssfl_eco_entry_239, /* 239 SSFL_NR_get_mempolicy */
    ssfl_eco_entry_240, /* 240 SSFL_NR_mq_open */
    ssfl_eco_entry_241, /* 241 SSFL_NR_mq_unlink */
    ssfl_eco_entry_242, /* 242 SSFL_NR_mq_timedsend */
    ssfl_eco_entry_243, /* 243 SSFL_NR_mq_timedreceive */
    ssfl_eco_entry_244, /* 244 SSFL_NR_mq_notify */
    ssfl_eco_entry_245, /* 245 SSFL_NR_mq_getsetattr */
    ssfl_eco_entry_246, /* 246 SSFL_NR_kexec_load */
    ssfl_eco_entry_247, /* 247 SSFL_NR_waitid */
    ssfl_eco_entry_248, /* 248 SSFL_NR_add_key */
    ssfl_eco_entry_249, /* 249 SSFL_NR_request_key */
    ssfl_eco_entry_250, /* 250 SSFL_NR_keyctl */
    ssfl_eco_entry_251, /* 251 SSFL_NR_ioprio_set */
    ssfl_eco_entry_252, /* 252 SSFL_NR_ioprio_get */
    ssfl_eco_entry_253, /* 253 SSFL_NR_inotify_init */
    ssfl_eco_entry_254, /* 254 SSFL_NR_inotify_add_watch */
    ssfl_eco_entry_255, /* 255 SSFL_NR_inotify_rm_watch */
    ssfl_eco_entry_256, /* 256 SSFL_NR_migrate_pages */
    ssfl_eco_entry_257, /* 257 SSFL_NR_openat */
    ssfl_eco_entry_258, /* 258 SSFL_NR_mkdirat */
    ssfl_eco_entry_259, /* 259 SSFL_NR_mknodat */
    ssfl_eco_entry_260, /* 260 SSFL_NR_fchownat */
    ssfl_eco_entry_261, /* 261 SSFL_NR_futimesat */
    ssfl_eco_entry_262, /* 262 SSFL_NR_newfstatat */
    ssfl_eco_entry_263, /* 263 SSFL_NR_unlinkat */
    ssfl_eco_entry_264, /* 264 SSFL_NR_renameat */
    ssfl_eco_entry_265, /* 265 SSFL_NR_linkat */
    ssfl_eco_entry_266, /* 266 SSFL_NR_symlinkat */
    ssfl_eco_entry_267, /* 267 SSFL_NR_readlinkat */
    ssfl_eco_entry_268, /* 268 SSFL_NR_fchmodat */
    ssfl_eco_entry_269, /* 269 SSFL_NR_faccessat */
    ssfl_eco_entry_270, /* 270 SSFL_NR_pselect6 */
    ssfl_eco_entry_271, /* 271 SSFL_NR_ppoll */
    ssfl_eco_entry_272, /* 272 SSFL_NR_unshare */
    ssfl_eco_entry_273, /* 273 SSFL_NR_set_robust_list */
    ssfl_eco_entry_274, /* 274 SSFL_NR_get_robust_list */
    ssfl_eco_entry_275, /* 275 SSFL_NR_splice */
    ssfl_eco_entry_276, /* 276 SSFL_NR_tee */
    ssfl_eco_entry_277, /* 277 SSFL_NR_sync_file_range */
    ssfl_eco_entry_278, /* 278 SSFL_NR_vmsplice */
    ssfl_eco_entry_279, /* 279 SSFL_NR_move_pages */
    ssfl_eco_entry_280, /* 280 SSFL_NR_utimensat */
    ssfl_eco_entry_281, /* 281 SSFL_NR_epoll_pwait */
    ssfl_eco_entry_282, /* 282 SSFL_NR_signalfd */
    ssfl_eco_entry_283, /* 283 SSFL_NR_timerfd_create */
    ssfl_eco_entry_284, /* 284 SSFL_NR_eventfd */
    ssfl_eco_entry_285, /* 285 SSFL_NR_fallocate */
    ssfl_eco_entry_286, /* 286 SSFL_NR_timerfd_settime */
    ssfl_eco_entry_287, /* 287 SSFL_NR_timerfd_gettime */
    ssfl_eco_entry_288, /* 288 SSFL_NR_accept4 */
    ssfl_eco_entry_289, /* 289 SSFL_NR_signalfd4 */
    ssfl_eco_entry_290, /* 290 SSFL_NR_eventfd2 */
    ssfl_eco_entry_291, /* 291 SSFL_NR_epoll_create1 */
    ssfl_eco_entry_292, /* 292 SSFL_NR_dup3 */
    ssfl_eco_entry_293, /* 293 SSFL_NR_pipe2 */
    ssfl_eco_entry_294, /* 294 SSFL_NR_inotify_init1 */
    ssfl_eco_entry_295, /* 295 SSFL_NR_preadv */
    ssfl_eco_entry_296, /* 296 SSFL_NR_pwritev */
    ssfl_eco_entry_297, /* 297 SSFL_NR_rt_tgsigqueueinfo */
    ssfl_eco_entry_298, /* 298 SSFL_NR_perf_event_open */
    ssfl_eco_entry_299, /* 299 SSFL_NR_recvmmsg */
    ssfl_eco_entry_300, /* 300 SSFL_NR_fanotify_init */
    ssfl_eco_entry_301, /* 301 SSFL_NR_fanotify_mark */
    ssfl_eco_entry_302, /* 302 SSFL_NR_prlimit64 */
    ssfl_eco_entry_303, /* 303 SSFL_NR_name_to_handle_at */
    ssfl_eco_entry_304, /* 304 SSFL_NR_open_by_handle_at */
    ssfl_eco_entry_305, /* 305 SSFL_NR_clock_adjtime */
    ssfl_eco_entry_306, /* 306 SSFL_NR_syncfs */
    ssfl_eco_entry_307, /* 307 SSFL_NR_sendmmsg */
    ssfl_eco_entry_308, /* 308 SSFL_NR_setns */
    ssfl_eco_entry_309, /* 309 SSFL_NR_getcpu */
    ssfl_eco_entry_310, /* 310 SSFL_NR_process_vm_readv */
    ssfl_eco_entry_311, /* 311 SSFL_NR_process_vm_writev */
    ssfl_eco_entry_312, /* 312 SSFL_NR_kcmp */
    ssfl_eco_entry_313, /* 313 SSFL_NR_finit_module */
    ssfl_eco_entry_314, /* 314 SSFL_NR_sched_setattr */
    ssfl_eco_entry_315, /* 315 SSFL_NR_sched_getattr */
    ssfl_eco_entry_316, /* 316 SSFL_NR_renameat2 */
    ssfl_eco_entry_317, /* 317 SSFL_NR_seccomp */
    ssfl_eco_entry_318, /* 318 SSFL_NR_getrandom */
    ssfl_eco_entry_319, /* 319 SSFL_NR_memfd_create */
    ssfl_eco_entry_320, /* 320 SSFL_NR_kexec_file_load */
    ssfl_eco_entry_321, /* 321 SSFL_NR_bpf */
    ssfl_eco_entry_322, /* 322 SSFL_NR_execveat */
    ssfl_eco_entry_323, /* 323 SSFL_NR_userfaultfd */
    ssfl_eco_entry_324, /* 324 SSFL_NR_membarrier */
    ssfl_eco_entry_325, /* 325 SSFL_NR_mlock2 */
    ssfl_eco_entry_326, /* 326 SSFL_NR_copy_file_range */
    ssfl_eco_entry_327, /* 327 SSFL_NR_preadv2 */
    ssfl_eco_entry_328, /* 328 SSFL_NR_pwritev2 */
    ssfl_eco_entry_329, /* 329 SSFL_NR_pkey_mprotect */
    ssfl_eco_entry_330, /* 330 SSFL_NR_pkey_alloc */
    ssfl_eco_entry_331, /* 331 SSFL_NR_pkey_free */
    ssfl_eco_entry_332, /* 332 SSFL_NR_statx */
    ssfl_eco_entry_333, /* 333 SSFL_NR_io_pgetevents */
    ssfl_eco_entry_334, /* 334 SSFL_NR_rseq */
    ssfl_eco_entry_335, /* 335 SSFL_NR_skygui */
    nullptr, /* 336 未定义/空洞 */
    nullptr, /* 337 未定义/空洞 */
    nullptr, /* 338 未定义/空洞 */
    nullptr, /* 339 未定义/空洞 */
    nullptr, /* 340 未定义/空洞 */
    nullptr, /* 341 未定义/空洞 */
    nullptr, /* 342 未定义/空洞 */
    nullptr, /* 343 未定义/空洞 */
    nullptr, /* 344 未定义/空洞 */
    nullptr, /* 345 未定义/空洞 */
    nullptr, /* 346 未定义/空洞 */
    nullptr, /* 347 未定义/空洞 */
    nullptr, /* 348 未定义/空洞 */
    nullptr, /* 349 未定义/空洞 */
    nullptr, /* 350 未定义/空洞 */
    nullptr, /* 351 未定义/空洞 */
    nullptr, /* 352 未定义/空洞 */
    nullptr, /* 353 未定义/空洞 */
    nullptr, /* 354 未定义/空洞 */
    nullptr, /* 355 未定义/空洞 */
    nullptr, /* 356 未定义/空洞 */
    nullptr, /* 357 未定义/空洞 */
    nullptr, /* 358 未定义/空洞 */
    nullptr, /* 359 未定义/空洞 */
    nullptr, /* 360 未定义/空洞 */
    nullptr, /* 361 未定义/空洞 */
    nullptr, /* 362 未定义/空洞 */
    nullptr, /* 363 未定义/空洞 */
    nullptr, /* 364 未定义/空洞 */
    nullptr, /* 365 未定义/空洞 */
    nullptr, /* 366 未定义/空洞 */
    nullptr, /* 367 未定义/空洞 */
    nullptr, /* 368 未定义/空洞 */
    nullptr, /* 369 未定义/空洞 */
    nullptr, /* 370 未定义/空洞 */
    nullptr, /* 371 未定义/空洞 */
    nullptr, /* 372 未定义/空洞 */
    nullptr, /* 373 未定义/空洞 */
    nullptr, /* 374 未定义/空洞 */
    nullptr, /* 375 未定义/空洞 */
    nullptr, /* 376 未定义/空洞 */
    nullptr, /* 377 未定义/空洞 */
    nullptr, /* 378 未定义/空洞 */
    nullptr, /* 379 未定义/空洞 */
    nullptr, /* 380 未定义/空洞 */
    nullptr, /* 381 未定义/空洞 */
    nullptr, /* 382 未定义/空洞 */
    nullptr, /* 383 未定义/空洞 */
    nullptr, /* 384 未定义/空洞 */
    nullptr, /* 385 未定义/空洞 */
    nullptr, /* 386 未定义/空洞 */
    nullptr, /* 387 未定义/空洞 */
    nullptr, /* 388 未定义/空洞 */
    nullptr, /* 389 未定义/空洞 */
    nullptr, /* 390 未定义/空洞 */
    nullptr, /* 391 未定义/空洞 */
    nullptr, /* 392 未定义/空洞 */
    nullptr, /* 393 未定义/空洞 */
    nullptr, /* 394 未定义/空洞 */
    nullptr, /* 395 未定义/空洞 */
    nullptr, /* 396 未定义/空洞 */
    nullptr, /* 397 未定义/空洞 */
    nullptr, /* 398 未定义/空洞 */
    nullptr, /* 399 未定义/空洞 */
    nullptr, /* 400 未定义/空洞 */
    nullptr, /* 401 未定义/空洞 */
    nullptr, /* 402 未定义/空洞 */
    nullptr, /* 403 未定义/空洞 */
    nullptr, /* 404 未定义/空洞 */
    nullptr, /* 405 未定义/空洞 */
    nullptr, /* 406 未定义/空洞 */
    nullptr, /* 407 未定义/空洞 */
    nullptr, /* 408 未定义/空洞 */
    nullptr, /* 409 未定义/空洞 */
    nullptr, /* 410 未定义/空洞 */
    nullptr, /* 411 未定义/空洞 */
    nullptr, /* 412 未定义/空洞 */
    nullptr, /* 413 未定义/空洞 */
    nullptr, /* 414 未定义/空洞 */
    nullptr, /* 415 未定义/空洞 */
    nullptr, /* 416 未定义/空洞 */
    nullptr, /* 417 未定义/空洞 */
    nullptr, /* 418 未定义/空洞 */
    nullptr, /* 419 未定义/空洞 */
    nullptr, /* 420 未定义/空洞 */
    nullptr, /* 421 未定义/空洞 */
    nullptr, /* 422 未定义/空洞 */
    nullptr, /* 423 未定义/空洞 */
    ssfl_eco_entry_424, /* 424 SSFL_NR_pidfd_send_signal */
    ssfl_eco_entry_425, /* 425 SSFL_NR_io_uring_setup */
    ssfl_eco_entry_426, /* 426 SSFL_NR_io_uring_enter */
    ssfl_eco_entry_427, /* 427 SSFL_NR_io_uring_register */
    ssfl_eco_entry_428, /* 428 SSFL_NR_open_tree */
    ssfl_eco_entry_429, /* 429 SSFL_NR_move_mount */
    ssfl_eco_entry_430, /* 430 SSFL_NR_fsopen */
    ssfl_eco_entry_431, /* 431 SSFL_NR_fsconfig */
    ssfl_eco_entry_432, /* 432 SSFL_NR_fsmount */
    ssfl_eco_entry_433, /* 433 SSFL_NR_fspick */
    ssfl_eco_entry_434, /* 434 SSFL_NR_pidfd_open */
    ssfl_eco_entry_435, /* 435 SSFL_NR_clone3 */
    ssfl_eco_entry_436, /* 436 SSFL_NR_close_range */
    ssfl_eco_entry_437, /* 437 SSFL_NR_openat2 */
    ssfl_eco_entry_438, /* 438 SSFL_NR_pidfd_getfd */
    ssfl_eco_entry_439, /* 439 SSFL_NR_faccessat2 */
    ssfl_eco_entry_440, /* 440 SSFL_NR_process_madvise */
    ssfl_eco_entry_441, /* 441 SSFL_NR_epoll_pwait2 */
    ssfl_eco_entry_442, /* 442 SSFL_NR_mount_setattr */
    ssfl_eco_entry_443, /* 443 SSFL_NR_quotactl_fd */
    ssfl_eco_entry_444, /* 444 SSFL_NR_landlock_create_ruleset */
    ssfl_eco_entry_445, /* 445 SSFL_NR_landlock_add_rule */
    ssfl_eco_entry_446, /* 446 SSFL_NR_landlock_restrict_self */
    ssfl_eco_entry_447, /* 447 SSFL_NR_memfd_secret */
    ssfl_eco_entry_448, /* 448 SSFL_NR_process_mrelease */
    ssfl_eco_entry_449, /* 449 SSFL_NR_futex_waitv */
    ssfl_eco_entry_450, /* 450 SSFL_NR_set_mempolicy_home_node */
    ssfl_eco_entry_451, /* 451 SSFL_NR_cachestat */
    ssfl_eco_entry_452, /* 452 SSFL_NR_fchmodat2 */
    ssfl_eco_entry_453, /* 453 SSFL_NR_map_shadow_stack */
    ssfl_eco_entry_454, /* 454 SSFL_NR_futex_wake */
    ssfl_eco_entry_455, /* 455 SSFL_NR_futex_wait */
    ssfl_eco_entry_456, /* 456 SSFL_NR_futex_requeue */
    ssfl_eco_entry_457, /* 457 SSFL_NR_statmount */
    ssfl_eco_entry_458, /* 458 SSFL_NR_listmount */
    ssfl_eco_entry_459, /* 459 SSFL_NR_lsm_get_self_attr */
    ssfl_eco_entry_460, /* 460 SSFL_NR_lsm_set_self_attr */
    ssfl_eco_entry_461, /* 461 SSFL_NR_lsm_list_modules */
    nullptr, /* 462 未定义/空洞 */
    nullptr, /* 463 未定义/空洞 */
    nullptr, /* 464 未定义/空洞 */
    nullptr, /* 465 未定义/空洞 */
    nullptr, /* 466 未定义/空洞 */
    nullptr, /* 467 未定义/空洞 */
    nullptr, /* 468 未定义/空洞 */
    nullptr, /* 469 未定义/空洞 */
    nullptr, /* 470 未定义/空洞 */
    nullptr, /* 471 未定义/空洞 */
    nullptr, /* 472 未定义/空洞 */
    nullptr, /* 473 未定义/空洞 */
    nullptr, /* 474 未定义/空洞 */
    nullptr, /* 475 未定义/空洞 */
    nullptr, /* 476 未定义/空洞 */
    nullptr, /* 477 未定义/空洞 */
    nullptr, /* 478 未定义/空洞 */
    nullptr, /* 479 未定义/空洞 */
    nullptr, /* 480 未定义/空洞 */
    nullptr, /* 481 未定义/空洞 */
    nullptr, /* 482 未定义/空洞 */
    nullptr, /* 483 未定义/空洞 */
    nullptr, /* 484 未定义/空洞 */
    nullptr, /* 485 未定义/空洞 */
    nullptr, /* 486 未定义/空洞 */
    nullptr, /* 487 未定义/空洞 */
    nullptr, /* 488 未定义/空洞 */
    nullptr, /* 489 未定义/空洞 */
    nullptr, /* 490 未定义/空洞 */
    nullptr, /* 491 未定义/空洞 */
    nullptr, /* 492 未定义/空洞 */
    nullptr, /* 493 未定义/空洞 */
    nullptr, /* 494 未定义/空洞 */
    nullptr, /* 495 未定义/空洞 */
    nullptr, /* 496 未定义/空洞 */
    nullptr, /* 497 未定义/空洞 */
    nullptr, /* 498 未定义/空洞 */
    nullptr, /* 499 未定义/空洞 */
    nullptr, /* 500 未定义/空洞 */
    nullptr, /* 501 未定义/空洞 */
    nullptr, /* 502 未定义/空洞 */
    nullptr, /* 503 未定义/空洞 */
    nullptr, /* 504 未定义/空洞 */
    nullptr, /* 505 未定义/空洞 */
    nullptr, /* 506 未定义/空洞 */
    nullptr, /* 507 未定义/空洞 */
    nullptr, /* 508 未定义/空洞 */
    nullptr, /* 509 未定义/空洞 */
    nullptr, /* 510 未定义/空洞 */
    nullptr, /* 511 未定义/空洞 */
};
