//SPDX-FileCopyrightText: 2026 Yo-yo-ooo
//SPDX-License-Identifier: MIT
/* ============================================================================
 * wl_protocol.h —— Wayland wire 协议常量（接口名 / opcode / 枚举）共享头。
 *
 * 本文件仅放纯常量与枚举，不依赖 libc，供 wayland_server.c / wayland_demo.c
 * 共同 include。opcode 编号与 upstream Wayland XML 协议保持一致：
 *   - wl_* 稳定协议 v1/v2；
 *   - zxdg_decoration_manager_v1（unstable v1）wire 名与 opcode 原样保留。
 * ==========================================================================*/
#ifndef WL_PROTOCOL_H
#define WL_PROTOCOL_H

/* ---- 全局接口名 ----------------------------------------------------------- */
#define WL_IFACE_WL_COMPOSITOR          "wl_compositor"
#define WL_IFACE_WL_SHM                 "wl_shm"
#define WL_IFACE_WL_SEAT                "wl_seat"
#define WL_IFACE_WL_OUTPUT              "wl_output"
#define WL_IFACE_XDG_WM_BASE            "xdg_wm_base"
#define WL_IFACE_ZDECOR_MGR             "zxdg_decoration_manager_v1"

/* ---- wl_display ---------------------------------------------------------- */
#define WL_DISPLAY_REQ_SYNC             0u
#define WL_DISPLAY_REQ_GET_REGISTRY     1u
#define WL_DISPLAY_EV_ERROR              0u
#define WL_DISPLAY_EV_DELETE_ID          1u

/* ---- wl_registry ---------------------------------------------------------- */
#define WL_REGISTRY_REQ_BIND             0u
#define WL_REGISTRY_EV_GLOBAL            0u
#define WL_REGISTRY_EV_GLOBAL_REMOVE     1u

/* ---- wl_callback ----------------------------------------------------------- */
#define WL_CALLBACK_EV_DONE              0u

/* ---- wl_compositor --------------------------------------------------------- */
#define WL_COMPOSITOR_REQ_CREATE_SURFACE 0u
#define WL_COMPOSITOR_REQ_CREATE_REGION  1u

/* ---- wl_shm --------------------------------------------------------------- */
#define WL_SHM_REQ_CREATE_POOL           0u
#define WL_SHM_EV_FORMAT                 0u
#define WL_SHM_FORMAT_ARGB8888           0u
#define WL_SHM_FORMAT_XRGB8888            1u

/* ---- wl_shm_pool ----------------------------------------------------------- */
#define WL_SHM_POOL_REQ_CREATE_BUFFER    0u
#define WL_SHM_POOL_REQ_DESTROY          1u
#define WL_SHM_POOL_REQ_RESIZE           2u

/* ---- wl_buffer ------------------------------------------------------------- */
#define WL_BUFFER_REQ_DESTROY            0u
#define WL_BUFFER_EV_RELEASE              0u

/* ---- wl_surface ------------------------------------------------------------ */
#define WL_SURFACE_REQ_DESTROY           0u
#define WL_SURFACE_REQ_ATTACH            1u
#define WL_SURFACE_REQ_DAMAGE            2u
#define WL_SURFACE_REQ_FRAME             3u
#define WL_SURFACE_REQ_COMMIT            6u
#define WL_SURFACE_REQ_DAMAGE_BUFFER     9u

/* ---- wl_seat --------------------------------------------------------------- */
#define WL_SEAT_REQ_GET_POINTER          0u
#define WL_SEAT_REQ_GET_KEYBOARD         1u
#define WL_SEAT_REQ_GET_TOUCH            2u
#define WL_SEAT_REQ_RELEASE               3u
#define WL_SEAT_EV_CAPABILITIES          0u
#define WL_SEAT_EV_NAME                   1u
#define WL_SEAT_CAP_POINTER              1u
#define WL_SEAT_CAP_KEYBOARD             2u
#define WL_SEAT_CAP_TOUCH                4u

/* ---- wl_pointer ------------------------------------------------------------ */
#define WL_POINTER_REQ_SET_CURSOR         0u
#define WL_POINTER_REQ_RELEASE            1u
#define WL_POINTER_EV_ENTER               0u
#define WL_POINTER_EV_LEAVE               1u
#define WL_POINTER_EV_MOTION              2u
#define WL_POINTER_EV_BUTTON              3u
#define WL_POINTER_EV_AXIS                4u
#define WL_POINTER_EV_FRAME               5u
#define WL_POINTER_EV_AXIS_SOURCE         6u
#define WL_POINTER_EV_AXIS_STOP           7u
#define WL_POINTER_EV_AXIS_DISCRETE       8u
#define WL_POINTER_AXIS_HORIZONTAL        0u
#define WL_POINTER_AXIS_VERTICAL          1u
#define WL_POINTER_AXIS_SOURCE_WHEEL      1u
#define WL_POINTER_BUTTON_STATE_RELEASED  0u
#define WL_POINTER_BUTTON_STATE_PRESSED   1u

/* ---- wl_keyboard ------------------------------------------------------------ */
#define WL_KEYBOARD_REQ_RELEASE           0u
#define WL_KEYBOARD_EV_KEYMAP             0u
#define WL_KEYBOARD_EV_ENTER              1u
#define WL_KEYBOARD_EV_LEAVE              2u
#define WL_KEYBOARD_EV_KEY                3u
#define WL_KEYBOARD_EV_MODIFIERS           4u
#define WL_KEYBOARD_KEYMAP_FORMAT_XKB     1u

/* ---- wl_touch --------------------------------------------------------------- */
#define WL_TOUCH_REQ_RELEASE              0u
#define WL_TOUCH_EV_DOWN                  0u
#define WL_TOUCH_EV_UP                    1u
#define WL_TOUCH_EV_MOTION                2u
#define WL_TOUCH_EV_FRAME                 3u
#define WL_TOUCH_EV_CANCEL                4u

/* ---- wl_output -------------------------------------------------------------- */
#define WL_OUTPUT_EV_GEOMETRY             0u
#define WL_OUTPUT_EV_MODE                 1u
#define WL_OUTPUT_EV_DONE                 2u
#define WL_OUTPUT_EV_SCALE                 3u
#define WL_OUTPUT_EV_NAME                 4u
#define WL_OUTPUT_EV_DESCRIPTION          5u
#define WL_OUTPUT_MODE_CURRENT            1u
#define WL_OUTPUT_MODE_PREFERRED          2u

/* ---- xdg_wm_base / xdg_surface / xdg_toplevel ------------------------------ */
#define XDG_WM_BASE_REQ_PING              1u
#define XDG_WM_BASE_REQ_GET_SURFACE       2u
#define XDG_WM_BASE_EV_PING               0u
#define XDG_SURFACE_REQ_DESTROY           0u
#define XDG_SURFACE_REQ_GET_TOPLEVEL      1u
#define XDG_SURFACE_REQ_ACK_CONFIGURE     4u
#define XDG_SURFACE_EV_CONFIGURE          0u
#define XDG_TOPLEVEL_REQ_DESTROY          0u
#define XDG_TOPLEVEL_REQ_SET_TITLE        2u
#define XDG_TOPLEVEL_REQ_SET_APP_ID       3u
#define XDG_TOPLEVEL_EV_CONFIGURE         0u
#define XDG_TOPLEVEL_EV_CLOSE             1u

/* ---- zxdg_decoration_manager_v1 / zxdg_toplevel_decoration_v1 -------------- */
#define ZDECOR_MGR_REQ_GET_TOPLEVEL_DECO  0u
#define ZDECOR_REQ_SET_MODE               0u
#define ZDECOR_REQ_UNSET_MODE             1u
#define ZDECOR_REQ_DESTROY                2u
#define ZDECOR_EV_CONFIGURE               0u
#define ZDECOR_MODE_CLIENT_SIDE           1u
#define ZDECOR_MODE_SERVER_SIDE           2u

#endif /* WL_PROTOCOL_H */
