<div dir="rtl">

<p align="center"><a href="README.md">English</a> · <b>فارسی</b></p>

> **MeshGate یک فورک از [C-Tunnel](https://github.com/CIAUB/C-Tunnel) ساخته‌ی CIAUB است.**
> Based on C-Tunnel by CIAUB — https://github.com/CIAUB/C-Tunnel

# MeshGate

تانل بین سرور **ایران** و یک یا چند سرور **خارج**، با مدیریت از **یک داشبورد وب**:

- **Testing (تست):** روش‌هایی را که انتخاب می‌کنید بین دو سرور می‌سازد، از هر کدام ترافیک واقعی عبور می‌دهد، دوباره حذفشان می‌کند و بهترین روش (و یک روش پشتیبان) را پیشنهاد می‌دهد.
- **Tunnels (تانل‌ها):** ساخت، ویرایش و حذف تانل؛ تانل‌های کرنل (GRE، GRETAP، IPIP، VXLAN، GENEVE، WireGuard و…)، انتقال‌های رمزنگاری‌شده (TCP، WS/WSS، QUIC، KCP، ICMP، fake-TCP و…) و افزونه‌ها (rathole، frp، gost، chisel، hysteria2، xray و…). چند تانل GRE روی همان دو سرور هم ممکن است.
- **Groups (گروه‌ها):** چند تانل پشت یک پورت با جابه‌جایی خودکار در صورت قطعی.
- **Live (زنده):** پهنای باند، پینگ، لاس و بار سرورها با نمودار.
- سرور ایران برای نصب و به‌روزرسانی به اینترنت آزاد نیاز ندارد؛ همه‌چیز را از خود داشبورد دریافت می‌کند.

## نصب

دو سرور لینوکس با systemd و دسترسی root لازم است (اوبونتو یا دبیان پیشنهاد می‌شود).

### ۱. سرور اصلی (داشبورد روی آن اجرا می‌شود؛ معمولاً خارج)

<div dir="ltr">

```bash
curl -fsSL https://raw.githubusercontent.com/Homiiix/meshgate/main/install.sh | sudo bash
```

</div>

نصب‌کننده سه سؤال کوتاه می‌پرسد:

1. **این سرور چیست؟** گزینه‌ی `1` (سرور اصلی).
2. **گواهی رایگان؟** با `Y` یک گواهی Let's Encrypt برای IP سرور گرفته می‌شود تا مرورگر بدون هشدار باز کند. پورت TCP 80 باید از اینترنت در دسترس باشد. خودش تمدید می‌شود.
3. **نام کاربری و رمز** داشبورد (اگر رمز را خالی بگذارید، یکی برایتان ساخته می‌شود).

در پایان یک کادر نشان می‌دهد با آدرس داشبورد، نام کاربری، رمز و قدم‌های بعدی.
پورت **TCP 8443** را در فایروال باز کنید.

### ۲. سرورهای دیگر (مثلاً ایران)

در داشبورد روی **Add server** بزنید. یک خط دستور نشان می‌دهد؛ آن را روی سرور دیگر اجرا کنید:

<div dir="ltr">

```bash
curl -fsSk --pinnedpubkey 'sha256//…' https://<dashboard-ip>:8443/install/<code> | sudo bash
```

</div>

سرور، MeshGate را **از داشبورد خودتان** دانلود می‌کند (بدون نیاز به گیت‌هاب یا اینترنت آزاد)، بررسی و نصب می‌کند و آنلاین می‌شود. هر خط یک ساعت اعتبار دارد. اجرای یک خط جدید روی سروری که قبلاً اضافه شده، آن را به‌روز می‌کند.

### ۳. ساخت تانل

1. **Testing** ← سرور ایران و خارج را انتخاب کنید، روش‌ها (All، یک preset یا Custom)، حالت **Quick** یا **Deep** و تعداد روش‌های هم‌زمان را مشخص کنید ← **Start test**. پیش‌فرض shortlist، Quick و Auto است و صفحه پیش از شروع زمان تقریبی را نشان می‌دهد. روش‌هایی که تا ۱۵ ثانیه جواب ندهند رد می‌شوند. تست به این نسخه روی هاب و هر دو سرور نیاز دارد؛ سرور قدیمی‌تر، از جمله 2.10.1، با دستور `meshgate-hub server update -all` رد می‌شود. جزئیات، زمان‌ها و نحوه‌ی اندازه‌گیری سرعت: [راهنمای تست](docs/testing.md).
2. **Tunnels** ← **New tunnel** ← سرورها، روش (یا روش پیشنهادی) و پورت‌ها.
3. بعداً با **Edit** سرورها، پورت یا روش را عوض کنید و با **Test** دوباره بررسی کنید. اگر ویرایش شکست بخورد، تانل قبلی دوباره راه‌اندازی می‌شود؛ تا وقتی یکی از سرورهای تانل آفلاین است، **Edit**، **Redeploy** و تغییر روش پشتیبان رد می‌شوند.

## کارهای روزمره

| کار | روش |
|---|---|
| انتقال هاب به سرور دیگر و پشتیبان‌گیری | **Overview → Move this hub to another server**: یک دستور روی سرور جدید، هاب و همه سرورها را منتقل می‌کند · [راهنمای پشتیبان رمزگذاری‌شده، بازیابی و بازگشت](docs/hub-move.md) |
| تغییر نام کاربری و رمز داشبورد | `sudo meshgate-hub passwd` |
| دیدن وضعیت یک سرور | `sudo meshgate` ← Status |
| سرور با چند IP | در فرم تونل **Iran IP** و **Kharej IP** را انتخاب کنید (یا `-iran-ip` و `-kharej-ip`). پورت‌های آن تونل فقط روی همان IP ایران باز می‌شوند، پس دو تونل می‌توانند هر دو 443 را بدهند. پشت NAT، آی‌پی عمومی را در **Servers → IPs** اضافه کنید. افزونه‌ها، WireGuard، GENEVE و روش‌های IPv6 این انتخاب را ندارند. اگر یک IP داخل ایران کار می‌کند ولی به خارج نمی‌رسد، آن را در **Users connect to** (یا `-port-ip`) بگذارید: کاربران به آن وصل می‌شوند و خود تونل از IP دیگر می‌رود |
| به‌روزرسانی | اول سرور اصلی: دوباره همان دستور نصب (یا `meshgate-hub update`). سپس سرورهای دیگر: `meshgate-hub server update -all` یا یک خط جدید از **Add server** |
| لاگ‌ها | `sudo meshgate` ← Logs |
| حذف | `sudo meshgate` ← Uninstall |

### نصب آفلاین

فایل `meshgate-offline-amd64.tar.gz` را از [Releases](https://github.com/Homiiix/meshgate/releases) بگیرید، روی سرور کپی کنید و:

<div dir="ltr">

```bash
tar xzf meshgate-offline-amd64.tar.gz
sudo bash meshgate-offline/install.sh
```

</div>

## خط فرمان

همه‌ی کارهای داشبورد از خط فرمان سرور اصلی هم انجام می‌شود (با دسترسی root). سرورها، تانل‌ها و گروه‌ها را می‌توانید با نام، شناسه یا آغاز یکتای نام یا شناسه‌ی آن‌ها بدهید. `-json` خروجی ماشینی می‌دهد و `-yes` سؤال‌های تأیید را رد می‌کند.

برای تست، از `-methods`، `-preset` و `-all` فقط یکی را بدهید (پیش‌فرض: shortlist). `-mode` حالت `quick` یا `deep` است و `-concurrency` تعیین می‌کند چند روش هم‌زمان ساخته شود (`auto` یا ۱ تا ۴)؛ سرعت همیشه یکی‌یکی اندازه‌گیری می‌شود. فهرست روش‌های انتخاب‌شده یا یک preset دیگر (به جز shortlist و all) در گزارش «partial test» نوشته می‌شود. جزئیات و زمان‌های اندازه‌گیری‌شده: [راهنمای تست](docs/testing.md).

<div dir="ltr">

```bash
meshgate-hub methods -goal ports -encrypted
meshgate-hub methods -presets
meshgate-hub test -iran tehran -kharej frankfurt
meshgate-hub test -iran tehran -kharej frankfurt -preset ports -concurrency 4
meshgate-hub test -iran tehran -kharej frankfurt -methods gre,ipip -mode deep
meshgate-hub test status
meshgate-hub test watch
meshgate-hub test stop
meshgate-hub tunnel create web -iran tehran -kharej frankfurt -method best -ports 443
meshgate-hub tunnels
meshgate-hub server update -all
```

</div>

## پورت‌ها

| پورت | کجا | برای چه |
|---|---|---|
| TCP 8443 | سرور اصلی | داشبورد و اتصال همه‌ی سرورها به آن |
| TCP 80 | سرور اصلی | فقط برای گواهی رایگان (چند ثانیه هر ۳ روز) |
| هر تانل | هر دو سرور | خود تانل؛ داشبورد نشان می‌دهد کدام |

## بدون داشبورد

حالت قدیمی (تنظیم دو طرف از منوی ترمینال و اتصال با لینک `ctunnel://`) هنوز کار می‌کند: `sudo meshgate classic`.
راهنما: [docs/STANDALONE_FA.md](docs/STANDALONE_FA.md)

## سازندگان

MeshGate یک **فورک** از [C-Tunnel](https://github.com/CIAUB/C-Tunnel) (سازنده: CIAUB) است و بخش‌هایی از کد [BackPack](https://github.com/AminMGMT/BackPack) (سازنده: Amin Mohammadi) را دارد.
افزونه‌ها فورک نیستند؛ برنامهٔ اصلی و دست‌نخوردهٔ سازندگانشان هستند که هنگام نیاز دانلود می‌شوند: [Backhaul](https://github.com/Musixal/Backhaul) (Musixal)، [frp](https://github.com/fatedier/frp) (fatedier)، [rathole](https://github.com/rathole-org/rathole) (rapiz1)، [chisel](https://github.com/jpillora/chisel) (Jaime Pillora)، [gost](https://github.com/go-gost/gost) (ginuerzh)، [Hysteria 2](https://github.com/apernet/hysteria) (Toby، apernet)، [pingtunnel](https://github.com/esrrhs/pingtunnel) (esrrhs)، [udp2raw](https://github.com/wangyu-/udp2raw) (wangyu-)، [paqet](https://github.com/hanselime/paqet) (hanselime)، [Xray-core](https://github.com/XTLS/Xray-core) (XTLS) و [WaterWall](https://github.com/radkesvat/WaterWall) (radkesvat).

مجوز و شرایط هر پروژه: [docs/THIRD-PARTY.md](docs/THIRD-PARTY.md)

## مجوز

MeshGate نرم‌افزار آزاد با مجوز [AGPL-3.0](LICENSE) است. برای انتساب و شرایط نام تجاری [NOTICE](NOTICE) را ببینید.

**Based on BackPack by Amin Mohammadi (AminMGMT)** — https://github.com/AminMGMT/BackPack

Based on C-Tunnel by CIAUB

https://github.com/CIAUB/C-Tunnel

</div>
