tshark -D

python capture_tls.py -i WLAN --host-ip 10.79.128.191 --db clienthello.db

python capture_tls_client_hello.py -i WLAN --host-ip 10.79.128.191 --db clienthello.db

((tls.handshake.type == 1 && ip.src == 10.79.128.191)||(((ip.dst == 10.79.128.191) && (_ws.col.protocol == "QUIC")) && (quic.header_form == 0 && quic))||(((tls.record.content_type == 23 || tls.record.opaque_type == 23) && ip.dst == 10.79.128.191)))


python capture_tls.py -i WLAN --host-ip 10.79.128.191 --db trash.db

***

测试流程：

1. 多流非并发（约30min）：

+ 清空浏览器缓存

+ (视频点播)
    + 0 ~ 3min：浏览器访问https://www.youtube.com/watch?v=CttzYQOV_ec
    + 3 ~ 6min：浏览器访问https://www.bilibili.com/video/BV1pL4y1q7mu/?spm_id_from=333.337.search-card.all.click&vd_source=acf5c2e5837a698024101aaf6bf0d161
+ (视频直播)
    + 6 ~ 9min：https://www.youtube.com/watch?v=dXIyMS61B68&list=RDdXIyMS61B68&start_radio=1
    + 9 ~ 12min：https://www.twitch.tv/devilcatwith2cat
+ (下载)
    + 12 ~ 15min：Apple Music：https://music.apple.com/cn/playlist/
    + 15 ~ 18min：Steam下载游戏CSGO
    + 18 ~ 21min：浏览器下载Ubuntu 22.04.2 LTS镜像 https://ubuntu.com/download/desktop/thank-you?version=24.04.3&architecture=amd64&lts=true
+ （视频会议）
    + 21 ~ 24min：开启zoom的快速会议，打开摄像头和麦克风，屏幕共享
+ (网页浏览)
    + 24 ~ 30min：浏览器随机访问网页：
        + 知乎 https://www.zhihu.com/
        + 谷歌 https://www.google.com/
        + 新浪微博 https://www.weibo.com/
        + Stack Overflow https://stackoverflow.com/
        + GitHub：https://github.com/
        + CSDN：https://www.csdn.net/
        + WANDS：https://wands.hk/
        + HKUST：https://hkust.edu.hk/

2. 多流并发（约5min）：
+ 清空浏览器缓存

+ 同时开启上述所有应用，持续5分钟