# iOS 17 上 netrb 到底怎么工作（官方实现反编译）

来源：[`SuperChaoM/iPhone15-3_17.6.1_21G101_Restore`](https://github.com/SuperChaoM/iPhone15-3_17.6.1_21G101_Restore) 里 `System/Library/PrivateFrameworks/Netrb.framework/` 的反编译产物（Hopper 输出，逐函数一个文件）。这份是 **iOS 17.6.1** 的 Netrb，和本机 17.1.1 同一代。

## 1. XPC 协议

客户端每个 API 都是一条 XPC 消息，`netrbXPCKey` 区分操作：

| opcode | API |
| --- | --- |
| 1000 | `_NETRBClientCreate` |
| 1001 | `_NETRBClientStartService` |
| 1002 | `_NETRBClientStopService` |
| 1004 | `_NETRBClientSetGlobalServiceState` |
| 1013 | `_NETRBClientGetExtName` |

`SetGlobalServiceState` 的消息体只有 `state`，**没有字典**——和 `toggleTether` 的反汇编一致。

## 2. StartService 客户端侧（`NETRBClientStartService.m`）

```c
xpc_dictionary_set_uint64(msg, netrbXPCKey, 1001);
xpc_dictionary_set_string(msg, netrbXPCClientID, client->id);
xpc_dictionary_set_uint64(msg, netrbXPCOpMode, opMode);
xpc_dictionary_set_uint64(msg, netrbXPCBridgeType, bridgeType);
xpc_dictionary_set_value (msg, netrbXPCInterfaceParam, param);   /* 原样透传 */
if (extName && *extName) {
    if (!strncmp(extName, netrbClientAnyExternal, 16))
        xpc_dictionary_set_string(msg, netrbXPCExtName, netrbXPCAnyExternal);
    else
        xpc_dictionary_set_string(msg, netrbXPCExtName, extName);
}
```

关键一句：

```c
if (client->started) { NETRBErrorLog("client already started a service"); return false; }
```

**一个 client 只能 start 一次。** 所以「先 `SetGlobalServiceState(1023)`，再拿同一个 client 调 `StartService` 重指上联」这条路在 iOS 17 上必然失败——这就是 1.5.0 的第二处错误。

## 3. 客户端参数校验（`Netrb.m` L945–L1110）

```c
if (!client)                              return "client handle cannot be NULL";
if ((unsigned)(opMode - 205) <= 0xFFFFFFFA) return "incorrect operation mode";   /* 只收 200..204 */
if ((unsigned)(bridge   - 304) <= 0xFFFFFFFB) return "incorrect bridge type";    /* 只收 300..303 */
if (extName && *extName &&
    strncmp(extName, netrbClientAnyExternal, 16) &&
    !if_nametoindex(extName))             return "incorrect external interface name";

if (!param || xpc_get_type(param) != XPC_TYPE_DICTIONARY) return "incorrect interface object";

deviceType = xpc_dictionary_get_int64(param, netrbClientDeviceType);
if (!deviceType || deviceType >= 7)       return "device type is incorrect";

if (deviceType != 1) {                    /* 1 = NETRB_DEVTYPE_AUTH */
    ifname = xpc_dictionary_get_string(param, netrbClientInterfaceName);
    if (!ifname || !if_nametoindex(ifname)) return "interface name is incorrect";
}

natType = xpc_dictionary_get_int64(param, netrbClientNatType);
if (!natType) natType = (opMode == 201) ? 500 : 501;
if (natType == 500) insert_nat66_params(param, msg);   /* 缺 DNS64/RA 参数就失败 */
```

逐条对上我们踩过的坑：

| 校验 | 1.5.0 / 1.6.0 的传参 | 结果 |
| --- | --- | --- |
| `DeviceType` 必填且 < 7 | 字典里只有 `InterfaceName` + `NetworkMask` | **"device type is incorrect"，直接被拒** |
| `extName` 必须 `if_nametoindex` 有效 | `utun7` 存在 | 通过 |
| `opMode` 200..204 | 201 | 通过 |
| `bridgeType` 300..303 | 300 | 通过 |
| `natType` 缺省时 201→500，需 NAT66 参数 | 没传 | 即使过了 DeviceType，也会在 NAT66 参数上失败 |
| client 只能 start 一次 | 开关之后又调一次 | **"client already started a service"** |

## 4. `interfaceParam` 到底是什么

从它要求的字段就能看出来：`DeviceType`、`InterfaceName`、`InterfaceMTU`、`InterfaceInstance`、`StartAddress` / `EndAddress`（`172.20.10.2`–`172.20.10.14` 这个 DHCP 池）、`NetworkMask`、`NatType`。

**这是「共享侧（内部）接口」的描述**——热点给客户端分地址的那一侧，不是上联。上联是 `extName`。

所以：

- 原版那六个字符串（`interfaceName` / `interfaceAddress` / `interfaceMask` / `networkMask` / `startAddress` / `endAddress`）是**内部接口**的键，当年用来把共享侧指到 VPN 侧的桥/接口；
- 我们的目标是换**上联**，只需要改 `extName`，`param` 一个字都不该动。

## 5. 正确的做法

```
系统（wifid / misd / sharingd）
   └─ _NETRBClientStartService(client, "pdp_ip0", 200, 300, param)
          ↑ 插件在这里拦下，把 "pdp_ip0" 换成 "utun7"，param 原样透传
   └─ netrbd 建 NAT：nat on utun7，客户端 172.20.10.x 走隧道
```

一旦 netrb 拒绝隧道，立刻用原 `extName` 重调一次，保证热点不会因此起不来。

1.7.0 就是按这个改的：

1. `tmr_startService` 只替换 `extName`，`param` 原样传；
2. 删掉「事后重指」——`client already started a service`，不可能成功；
3. 失败自动回退原上联；
4. `toggletether` 不再自己调 `StartService`（它也只能 toggle 状态）；
5. 每次改写后用 `GetExtName` 读回真实外部接口。

## 6. 复现

```bash
# 客户端
curl -H "Accept: application/vnd.github.raw" \
  "https://api.github.com/repos/SuperChaoM/iPhone15-3_17.6.1_21G101_Restore/contents/System/Library/PrivateFrameworks/Netrb.framework/Netrb.m"

# 服务端校验在 Netrb.m 的 _NETRBClientStartService（约 L900–L1180）
```
