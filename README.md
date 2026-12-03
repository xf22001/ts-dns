# Telescope DNS

[![GitHub release (latest by date)](https://img.shields.io/github/v/release/wolf-joe/ts-dns)](https://github.com/wolf-joe/ts-dns/releases)
[![Go](https://github.com/wolf-joe/ts-dns/actions/workflows/go.yml/badge.svg)](https://github.com/wolf-joe/ts-dns/actions/workflows/go.yml)
[![codecov](https://codecov.io/gh/wolf-joe/ts-dns/branch/master/graph/badge.svg)](https://codecov.io/gh/wolf-joe/ts-dns)
[![Go Report Card](https://goreportcard.com/badge/github.com/wolf-joe/ts-dns)](https://goreportcard.com/report/github.com/wolf-joe/ts-dns)
![GitHub](https://img.shields.io/github/license/wolf-joe/ts-dns)

> 灵活快速的DNS分组转发器

## 设计目标
### 灵活解析
* 支持按ABP风格规则/`GFWList`对DNS请求进行分组（支持本地文件与远程URL定时拉取更新）
* 支持按CIDR对DNS请求进行重定向
* 支持DNS over UDP/TCP/TLS/HTTPS、socks5代理、ECS；DoH上游域名支持解析A/AAAA记录
* 支持将查询结果中的IPv4地址添加至IPSet
### 快速解析
* 支持并发请求上游DNS，选择最快响应
* 选择ping值最低的IP地址（tcp/icmp ping）
* 支持hosts/DNS缓存/屏蔽指定查询类型
* 支持热重载配置文件

## 解析流程
![arch.drawio.svg](doc/arch.drawio.svg)

```
查找hosts -> 查找缓存 -> 匹配规则 -> 指定group处理 -> 重定向 -> 设置缓存
```

## 使用说明

1. 在[Releases页面](https://github.com/wolf-joe/ts-dns/releases)下载对应系统和平台的压缩包；
2. 解压后按需求编辑配置文件`ts-dns.yaml`（可选）并运行进程：
  ```shell
  # ./ts-dns -h  # 显示命令行帮助信息
  # ./ts-dns -c ts-dns.yaml  # 指定配置文件名
  ./ts-dns
  kill -SIGHUP <PID> # 重载配置文件
  ```

## 配置示例

> 完整配置文件参见`ts-dns-full.yaml`

1. 默认配置（`ts-dns.yaml`），开箱即用
  ```yaml
  listen: ":53"

  groups:
    clean:
      dns:
        - "223.5.5.5"
        - "114.114.114.114"

    dirty:
      dns:
        - "" # 省略
      gfwlist_file: "gfwlist.txt"
  ```

2. 选择ping值最低的IP地址（启用时建议以root权限运行本程序）
  ```yaml
  # ...
  groups:
    clean:
      dns:
        - "223.5.5.5"
        - "114.114.114.114"
      fastest_ip: true
  # ...
  ```

3. 指定hosts文件和自定义hosts（支持单IP、多IP列表及IPv4/IPv6双栈）
  ```yaml
  # ...
  hosts_files:
    - "adaway.txt"
  hosts:
    "www.example.com": "1.1.1.1"
    "dual.example.com":
      - "1.1.1.1"
      - "2606:4700::1111"
    "*.multi.example.com": ["1.1.1.1", "1.0.0.1"]
  # ...
  ```

4. 使用socks5代理转发DNS请求（支持全局/组级配置与按单条上游覆盖）
  ```yaml
  # ...
  socks5: "127.0.0.1:1080"   # 可选：全局 socks5 代理
  groups:
    dirty:
      # socks5: "127.0.0.1:1080"   # 可选：覆盖全局
      dns:
        - "8.8.8.8"                 # 不写 proxy，直连
        - addr: "223.5.5.5"
          proxy: true               # 走全局/组 socks5
      doh:
        - url: "https://dns.google/dns-query"
          proxy: true               # 走全局/组 socks5
        - url: "https://doh.pub/dns-query"
          proxy: false              # 直连
        - url: "https://doh.okcat.cc.cd/dns-query"   # 不写，直连
      # ...
  ```

  `proxy` 语义：不写 = 直连；`true` = 走全局或组 `socks5`；`false` = 直连。
  组内 `socks5` 优先于全局 `socks5`。
  只有全局或组里配置了 `socks5` 时才允许给单条 upstream 写 `proxy`，否则启动报错。
  `gfwlist_proxy`（可选）：下载 `gfwlist_url` 时是否走代理；不写 = 跟随全局/组 `socks5`，`false` = 强制直连，`true` = 强制走代理（未配置 socks5 会报错）。
  也兼容旧的纯字符串写法，如 `dns: ["8.8.8.8"]` / `doh: ["https://dns.google/dns-query"]`。

5. 使用DoH上游（支持域名或IP地址，域名会同时解析A/AAAA记录）
  ```yaml
  # ...
  groups:
    dirty:
      doh:
        - "https://cloudflare-dns.com/dns-query"
        - "https://1.1.1.1/dns-query"
        - "https://[2606:4700:4700::1111]/dns-query"
      # ...
  ```

6. 转发至上游DNS时默认附带指定ECS信息（暂不支持DOH）
  ```yaml
  # ...
  groups:
    clean:
      ecs: "1.2.4.0/24"
      # ...
  ```

7. 自定义域名分组
  ```yaml
  # ...
  groups:
    work:
      dns:
        - "10.1.1.1"
      rules:
        - "company.com"
      # ...
  ```

8. 动态添加IPSet记录（使用前请阅读`ts-dns-full.yaml`对应说明）
  ```yaml
  # ...
  groups:
    dirty:
      ipset: "blocked"
      ipset_ttl: 86400
      # ...
  ```


## 未来规划

- [x] 支持定期拉取最新gfwlist
- [ ] 支持http接口管理
- [ ] 降低gfwlist的匹配优先级
- [ ] DoT/GFWList域名解析自闭环

## 特别鸣谢
* [github.com/arloan/prdns](https://github.com/arloan/prdns)
* [github.com/gfwlist/gfwlist](https://github.com/gfwlist/gfwlist)
