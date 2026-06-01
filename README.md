# FunMeGo VPN

FunMeGo VPN 是一款面向 Windows 用户的 SING-BOX VPN 客户端，支持订阅导入、规则分流、多协议节点和一键连接，适合普通用户快速上手，也适合临时办公、日常使用和便携部署。

## 功能特点

- Windows VPN 客户端
- 支持订阅导入
- 支持规则分流
- 支持多协议节点
- 支持便携版使用
- 支持一键连接
- 支持常用规则与节点管理

## 适合人群

- 想要下载 Windows 电脑版 VPN 的用户
- 需要订阅导入和规则分流的普通用户
- 需要临时办公、跨设备使用的用户
- 需要便携版 VPN 客户端的用户

## 关键词

Windows VPN、电脑版VPN、VPN下载、订阅导入、规则分流、多协议节点、便携版VPN、一键连接、FunMeGo VPN

## 打包构建

### 环境要求
- Windows 10/11
- Go 1.22+
- Node.js 18+
- Wails CLI

### 构建步骤
1. 进入项目目录
2. 安装前端依赖
3. 编译生成桌面客户端

### 常用命令
```powershell
cd GO自开发端\GoSingboxLite
go mod tidy
cd frontend
npm install
cd ..
wails build -clean
