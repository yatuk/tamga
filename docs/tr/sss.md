# Sık sorulan sorular

Bu sayfa, İngilizce [docs/faq.md](../faq.md) dosyasının
[`2c2e08b`](https://github.com/yatuk/tamga/blob/2c2e08b5e30e724986251e82c354231eb2b11957/docs/faq.md)
commit'indeki halinin çevirisidir. İkisi ayrışırsa İngilizcesi geçerlidir.
Terimler [kurulum ve işletim kılavuzundaki](kurulum-ve-isletim.md) gibi
kullanıldı.

**S: Veri ağımızın dışına çıkıyor mu?**
C: Tamga kendi sunucularınızda çalışır ve prompt'ları kendine ait hiçbir
servise göndermez. LLM sağlayıcısına giden istek ise, policy tarayıcıların
bulduklarına uygulandıktan sonra, yine ağınızdan çıkar: depoyla gelen
policy'de ulusal kimlik numaraları, kart numaraları ve gizli bilgiler isteği
engeller, diğer kişisel veriler maskelenir. Tarayıcıların kaçırdığı veri
olduğu gibi iletilir.

İstek metnini dışarı taşıyabilecek bir yol daha vardır; iki anahtarını da
açmadığınız sürece kapalıdır. `TAMGA_ANALYZER_SEND_CONTENT=true` iken proxy,
iletilen isteklerin bir kopyasını analyzer'a gönderir (iletildiği haliyle:
policy'nin maskelediği yerler maskelidir, engellenen istek hiçbir zaman
gönderilmez). `TAMGA_LLM_JUDGE=anthropic` ve bir `ANTHROPIC_API_KEY` de
verilmişse analyzer'daki LLM judge, böyle bir isteğin en fazla ilk 2.000
karakterini Anthropic'e gönderir. Anthropic anahtarı tek başına hiçbir şeyi
açmaz. Ayrıntılar ve analyzer'ın neleri indirdiği
[işletim belgesindedir](../operations.md#analyzer).

**S: Tamga'nın, sağlayıcıların kendi korumalarından (guardrails) farkı ne?**
C: Sağlayıcı korumaları (Anthropic, OpenAI) o sağlayıcıya özgüdür ve
yalnızca onun modellerinde geçerlidir. Tamga, sizin yazdığınız tek bir
policy'yi hizmet verdiği bütün sağlayıcı yollarına uygular ve her kararı
kendi Postgres veritabanınızdaki istek kaydına (request log) yazar:
sağlayıcı, model, işlem, maskelenmiş bulgular, token sayıları ve gecikme.
Prompt ve yanıt metinleri saklanmaz. Bu kaydın BDDK ya da KVKK açısından
yeterli olup olmadığına siz ve denetçiniz karar verirsiniz;
[uyum sayfaları](../compliance/) gereklilikleri kontrollerle eşleştirir.

**S: Tamga çökerse ne olur?**
C: Tamga istek yolunun üzerindedir. Proxy'nin kendisi çalışmıyorken ona
yönlendirilmiş uygulamalar yanıt alamaz. Proxy ayaktayken tarama başarısız
olursa (bir tarayıcı hata verir, zaman aşımına uğrar ya da yük altında
atlanırsa) ne olacağını `scan.on_error` belirler. Bu anahtarın bulunmadığı
bir policy, düz bir sohbet isteğini çalışabilen tarayıcıların bulgularına
göre değerlendirir ve `X-Tamga-Scan-Degraded: true` ile iletir. Bu bulgular
maskeleme gerektiriyorsa iletmez: metin yarım maskelenmiş halde gönderilmez,
istek 503 alır. Araç sonucu ya da araç tanımı içeren istek de 503 alır.
Depoyla gelen `proxy/tamga-policy.yaml` dosyasında `on_error: block`
ayarlıdır ve 503 döner. Model sağlayıcısındaki hataları ise devre kesici
(circuit breaker) ve yeniden denemeler karşılar.

**S: Tarama gecikme ekler mi?**
C: Evet. Statik tarama aşaması (Aho-Corasick DFA ve doğrulayıcılar) istek
yolunda çalışır ve maliyeti metnin uzunluğuyla artar. Analyzer (Presidio NER
ve açıksa LLM judge) karardan sonra, yalnızca `TAMGA_ANALYZER_SEND_CONTENT`
ayarlıysa ve risk puanı orta aralıkta olan iletilmiş istekler için çalışır.
Kararı değiştirmez; bulduklarını proxy yalnızca sayı olarak loglar, bulgular
hiçbir yerde saklanmaz. Tarama aşaması ve proxy yolunun tamamı için ölçülen
değerler [benchmarks](../benchmarks/README.md) sayfasında,
[README](../../README.md#what-it-catches) içinde ve
`tests/stress/baseline.json` dosyasındadır; burada tekrarlanmaz.

**S: Tamga'yı Docker olmadan çalıştırabilir miyim?**
C: Evet. Go ile yazılmış proxy tek bir çalıştırılabilir dosyadır. PostgreSQL
ve Redis isteğe bağlıdır (geliştirme için bellek içi karşılıkları yeterlidir).
Doğrudan sunucuya kurulum için `proxy/README.md` dosyasına bakın.

**S: Tamga, düzenlemeye tabi ortamlarda üretime hazır mı?**
C: Tamga henüz 1.0 sürümüne ulaşmadı. IP izin listeleri, isteğe bağlı mTLS,
yönetim API'sinde rol denetimi, yönetim işlemleri için hash zinciriyle bağlı
bir denetim kaydı ve KVKK, BDDK ve GDPR gerekliliklerini kontrollerle
eşleştiren sayfalar vardır. Hash zinciri istek kararlarını kapsamaz: onlar
istek kaydındadır ve bu kayıt zincirli değildir. Proxy'nin kurduğu haliyle
mTLS'in testi yoktur. Nelerin uçtan uca test edildiği, nelerin edilmediği
[README](../../README.md#project-status) içinde listelenir. Üretime almadan
önce kendi hazırlık (staging) ortamınızda değerlendirin.
