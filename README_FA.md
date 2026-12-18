<div dir="rtl">

<p align="center"><a href="README.md">English</a> · <b>فارسی</b></p>

> **MeshGate یک فورک از [C-Tunnel](https://github.com/CIAUB/C-Tunnel) ساخته‌ی CIAUB است.**
> Based on C-Tunnel by CIAUB — https://github.com/CIAUB/C-Tunnel

# MeshGate

تانل بین سرور **ایران** و یک یا چند سرور **خارج**، با مدیریت از **یک داشبورد وب**:

- **Testing (تست):** همه‌ی روش‌ها را بین دو سرور می‌سازد، ترافیک واقعی از آن‌ها عبور می‌دهد، دوباره حذفشان می‌کند و بهترین روش (و یک روش پشتیبان) را پیشنهاد می‌دهد.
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

1. **Testing** ← سرور ایران و خارج را انتخاب کنید ← **Start test** (حدود ۶ دقیقه). روش‌هایی که تا ۱۵ ثانیه جواب ندهند رد می‌شوند.
2. **Tunnels** ← **New tunnel** ← سرورها، روش (یا روش پیشنهادی) و پورت‌ها.
3. بعداً با **Edit** سرورها، پورت یا روش را عوض کنید و با **Test** دوباره بررسی کنید.

## کارهای روزمره

| کار | روش |
|---|---|
| پشتیبان‌گیری و انتقال هاب | **Overview → Back up or move this hub** · [راهنمای پشتیبان رمزگذاری‌شده، بازیابی و بازگشت](docs/hub-move.md) |
| تغییر نام کاربری و رمز داشبورد | `sudo meshgate-hub passwd` |
| دیدن وضعیت یک سرور | `sudo meshgate` ← Status |
| به‌روزرسانی | سرور اصلی: دوباره همان دستور نصب. سرورهای دیگر: یک خط جدید از **Add server** |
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

## پورت‌ها

| پورت | کجا | برای چه |
|---|---|---|
| TCP 8443 | سرور اصلی | داشبورد و اتصال همه‌ی سرورها به آن |
| TCP 80 | سرور اصلی | فقط برای گواهی رایگان (چند ثانیه هر ۳ روز) |
| هر تانل | هر دو سرور | خود تانل؛ داشبورد نشان می‌دهد کدام |

## بدون داشبورد

حالت قدیمی (تنظیم دو طرف از منوی ترمینال و اتصال با لینک `ctunnel://`) هنوز کار می‌کند: `sudo meshgate classic`.
راهنما: [docs/STANDALONE_FA.md](docs/STANDALONE_FA.md)

## مجوز

MeshGate نرم‌افزار آزاد با مجوز [AGPL-3.0](LICENSE) است. برای انتساب و شرایط نام تجاری [NOTICE](NOTICE) را ببینید.

**Based on BackPack by Amin Mohammadi (AminMGMT)** — https://github.com/AminMGMT/BackPack

Based on C-Tunnel by CIAUB

https://github.com/CIAUB/C-Tunnel

</div>
