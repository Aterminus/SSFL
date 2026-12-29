//SPDX-FileCopyrightText: 2026 Yo-yo-ooo
//SPDX-License-Identifier: MIT
/* ============================================================================
 * x11_proto.h —— X11 Core / MIT-SHM wire 常量与字节序小工具（server 与 demo 共用）。
 *
 * 仅依赖 <stdint.h>/<stddef.h>，无 libc；opcode / 事件 / 错误码 / 掩码与
 * X11 Xproto.h 对齐。小端（LSBFirst）编解码，CARD16/CARD32 均按 LE 读写。
 * ==========================================================================*/
#ifndef X11_PROTO_H
#define X11_PROTO_H

#include <stdint.h>
#include <stddef.h>

/* -------------------------------------------------------------------------- */
/* Linux x86_64 原生系统调用号（与 SSFL eco 表一致）                          */
/* -------------------------------------------------------------------------- */
#define LX_NR_read          0u
#define LX_NR_write         1u
#define LX_NR_close         3u
#define LX_NR_poll          7u
#define LX_NR_socket        41u
#define LX_NR_connect       42u
#define LX_NR_accept        43u
#define LX_NR_shutdown      48u
#define LX_NR_bind          49u
#define LX_NR_listen        50u
#define LX_NR_shmget        29u
#define LX_NR_shmat         30u
#define LX_NR_shmdt         67u
#define LX_NR_nanosleep     35u
#define LX_NR_sched_yield   24u
#define LX_NR_exit          60u

#define AF_UNIX             1u
#define SOCK_STREAM         1u

#define POLLIN              0x001u
#define POLLOUT             0x004u
#define POLLERR             0x008u
#define POLLHUP             0x010u

/* SysV IPC 标志 */
#define IPC_PRIVATE_KEY     0u
#define IPC_CREAT           01000u
#define SHM_RDONLY         010000u

/* -------------------------------------------------------------------------- */
/* X11 Core 请求 opcode（Xproto.h 表，与既有 demo/server 口径一致）          */
/* -------------------------------------------------------------------------- */
#define XOP_CreateWindow          1u
#define XOP_ChangeWindowAttributes 2u
#define XOP_GetWindowAttributes   3u
#define XOP_DestroyWindow         4u
#define XOP_DestroySubwindows     5u
#define XOP_ChangeSaveSet         6u
#define XOP_ReparentWindow        7u
#define XOP_MapWindow             8u
#define XOP_MapSubwindows         9u
#define XOP_UnmapWindow          10u
#define XOP_UnmapSubwindows       11u
#define XOP_ConfigureWindow       12u
#define XOP_CirculateWindow       13u
#define XOP_GetGeometry           14u
#define XOP_QueryTree             15u
#define XOP_InternAtom            16u
#define XOP_GetAtomName           17u
#define XOP_ChangeProperty        18u
#define XOP_DeleteProperty        19u
#define XOP_GetProperty           20u
#define XOP_ListProperties        21u
#define XOP_SetSelectionOwner     22u
#define XOP_GetSelectionOwner     23u
#define XOP_SendEvent             25u
#define XOP_QueryPointer          35u
#define XOP_SetInputFocus         42u
#define XOP_GetInputFocus         43u
#define XOP_QueryKeymap           44u
#define XOP_CreateGC              55u
#define XOP_ChangeGC              56u
#define XOP_CopyGC                57u
#define XOP_FreeGC                60u
#define XOP_ClearArea             61u
#define XOP_CopyArea              62u
#define XOP_PolyRectangle         67u
#define XOP_PolyFillRectangle     70u
#define XOP_PutImage              72u
#define XOP_GetImage              73u
#define XOP_QueryExtension        98u
#define XOP_ListExtensions        99u
#define XOP_ChangeKeyboardMapping 100u
#define XOP_GetKeyboardMapping    101u
#define XOP_ChangeKeyboardControl 102u
#define XOP_GetKeyboardControl    103u

/* -------------------------------------------------------------------------- */
/* X11 事件类型号                                                              */
/* -------------------------------------------------------------------------- */
#define XEV_KeyPress       2u
#define XEV_KeyRelease     3u
#define XEV_ButtonPress    4u
#define XEV_ButtonRelease  5u
#define XEV_MotionNotify   6u
#define XEV_EnterNotify    7u
#define XEV_LeaveNotify    8u
#define XEV_FocusIn        9u
#define XEV_FocusOut       10u
#define XEV_KeymapNotify   11u
#define XEV_Expose         12u
#define XEV_DestroyNotify  17u
#define XEV_UnmapNotify    18u
#define XEV_MapNotify      19u
#define XEV_PropertyNotify 28u
#define XEV_MappingNotify  34u

/* 错误码 */
#define XERR_Request       1u
#define XERR_Value         2u
#define XERR_Window       3u
#define XERR_Pixmap       4u
#define XERR_Atom         5u
#define XERR_Cursor       6u
#define XERR_Match        8u
#define XERR_Drawable     9u
#define XERR_Access       10u
#define XERR_Alloc        12u
#define XERR_GContext     14u
#define XERR_IDChoice     15u
#define XERR_Length       17u
#define XERR_Implementation 18u

/* 鼠标按钮：1 左 2 中 3 右 4 滚轮上 5 滚轮下 6 水平左 7 水平右 */
#define XBTN_Left       1u
#define XBTN_Middle     2u
#define XBTN_Right      3u
#define XBTN_WheelUp    4u
#define XBTN_WheelDown  5u
#define XBTN_WheelLeft  6u
#define XBTN_WheelRight 7u

/* 状态掩码 */
#define XSTATE_Shift     0x0001u
#define XSTATE_Lock     0x0002u
#define XSTATE_Control   0x0004u
#define XSTATE_Mod1      0x0008u
#define XSTATE_Mod2      0x0010u
#define XSTATE_Mod3      0x0020u
#define XSTATE_Mod4      0x0040u
#define XSTATE_Mod5      0x0080u
#define XSTATE_Btn1      0x0100u
#define XSTATE_Btn2      0x0200u
#define XSTATE_Btn3      0x0400u
#define XSTATE_Btn4      0x0800u
#define XSTATE_Btn5      0x1000u

/* 事件掩码位（X.h 标准） */
#define XEVMASK_KeyPress      0x00000001u
#define XEVMASK_KeyRelease    0x00000002u
#define XEVMASK_ButtonPress   0x00000004u
#define XEVMASK_ButtonRelease 0x00000008u
#define XEVMASK_EnterWindow   0x00000010u
#define XEVMASK_LeaveWindow   0x00000020u
#define XEVMASK_PointerMotion 0x00000040u
#define XEVMASK_KeymapState   0x00002000u
#define XEVMASK_Exposure      0x00004000u
#define XEVMASK_Structure     0x00010000u
#define XEVMASK_Substructure  0x00040000u
#define XEVMASK_FocusChange   0x00100000u
#define XEVMASK_PropertyChange 0x00200000u

/* CreateWindow value-mask 位 */
#define CWM_BackPixel     0x00000002u
#define CWM_BorderPixel   0x00000008u
#define CWM_EventMask     0x00000800u
#define CWM_BackPixmap    0x00000001u
#define CWM_BorderPixmap  0x00000004u
#define CWM_Cursor        0x00002000u

/* GC value-mask 位 */
#define GCM_Foreground    0x00000004u
#define GCM_Background    0x00000008u
#define GCM_LineWidth     0x00000010u

/* ConfigureWindow value-mask 位 */
#define CFG_X             0x00000001u
#define CFG_Y             0x00000002u
#define CFG_Width         0x00000004u
#define CFG_Height        0x00000008u
#define CFG_BorderWidth   0x00000010u
#define CFG_StackMode     0x00000040u

/* 焦点 revert-to */
#define FOCUS_RevertNone       0u
#define FOCUS_RevertPointerRoot 1u
#define FOCUS_RevertParent     2u

/* -------------------------------------------------------------------------- */
/* MIT-SHM 扩展（major opcode 由 QueryExtension 协商；此处为服务端分配值）     */
/* -------------------------------------------------------------------------- */
#define SHM_EXT_MAJOR_OPCODE  128u
#define SHM_MINOR_Attach       0u
#define SHM_MINOR_Detach       1u
#define SHM_MINOR_PutImage    2u
#define SHM_MINOR_GetImage    3u
#define SHM_MINOR_QueryVersion 4u
#define SHM_MINOR_QueryImageFormat 5u

/* 固定资源 id（Setup 回复契约） */
#define X11_ROOT_ID       0x00000020u
#define X11_CMAP_ID      0x00000021u
#define X11_VISUAL_ID    0x00000022u

#define X11_MIN_KEYCODE   8u
#define X11_MAX_KEYCODE  255u

/* -------------------------------------------------------------------------- */
/* 小端读写                                                                    */
/* -------------------------------------------------------------------------- */
static inline uint16_t xrd16(const uint8_t *p)
{
    return (uint16_t)(p[0] | ((uint16_t)p[1] << 8));
}

static inline uint32_t xrd32(const uint8_t *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static inline void xwr16(uint8_t *p, uint16_t v)
{
    p[0] = (uint8_t)v;
    p[1] = (uint8_t)(v >> 8);
}

static inline void xwr32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)v;
    p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)(v >> 16);
    p[3] = (uint8_t)(v >> 24);
}

#endif /* X11_PROTO_H */
