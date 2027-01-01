import os,sys; sys.dont_write_bytecode=True; sys.path.insert(0,os.path.dirname(os.path.abspath(__file__))); import ct_watch as c
m=c.Matcher(c.BRANDS,['meinefirma-test.de','beispielhaus.de','mmuster.de','abc.de'],[],c.HARMLESS)
cases={'paypal-login.example':'block','paypal.com.account-check.example':'block','paypal-com.example':'block','www.paypal.com':None,'sparkasse-pushtan-verify.example':'block','sparkasse-musterstadt.de':'watch','dhl-paket-gebuehr.example':'block','sedhlm.example':None,'dhl.de':None,'pineapple-shop.example':None,'s3.eu-central-1.amazonaws.com':None,'x.cache.amazonaws.com.cn':None,'amazon-de-konto.example':'block','mail.example.org':None,'volksbank.de.sicherheit.example':'block','dhlogistics.example':None,'amazon.fr':'watch',
 'paypa1.com':'block','paypa1-login.example':'block','rnicrosoft.com':'block','xn--pypal-4ve.com':'block','pay-pal-secure.example':'block','paypall-konto.example':'block','sparkase-login.example':'block','netfilx.example':'watch','amazone-jungle.example':None,'rnicrosoft365.example':'block','aguasamazonicas.example':None,'klara.example':None,
 'www.beispielhaus.de':'eigene','beispielhaus.com':'watch','beispielhauss.de':'watch','beispie1haus.de':'block','beispielhaus-login.example':'block','beispielhaus.de.evil.example':'block',
 'preparaimmusterista.example':None,'muster.example':None,'mmusterr.example':'watch','shop.mmustar.example':'watch','mmustar.other.example':None,'mmuster.example':'watch','abc.example':'watch','abc-login.example':'watch','shop.abc.other.example':None,'abc.de.evil.example':'block','1-4bc.pages.example':None,'www.abc.de':'eigene'}
bad=0
for h,w in cases.items():
    r=m.classify(h); g=r[0] if r else None
    if g!=w: bad+=1; print('FALSCH',h,r,'statt',w)
print(len(cases),'Faelle,',bad,'falsch')
