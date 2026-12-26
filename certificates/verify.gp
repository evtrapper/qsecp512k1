\\ qsecp512k1
\\ Copyright (c) 2026 MORFMOD INC
\\ SPDX-License-Identifier: MIT

\\ qsecp512k1 by MORFMOD. Run from the project root using PARI/GP.
\\ Only accept a single canonical list of integers, never a script.
checkcert(file, target) =
{
  my(lines=readstr(file), v, c);
  if(#lines != 1 || #lines[1] > 65536, error("invalid certificate size"));
  v=Vecsmall(lines[1]);
  for(i=1,#v,
    if(!((v[i]>=48 && v[i]<=57) || v[i]==91 || v[i]==93 || v[i]==32 ||
         v[i]==44 || v[i]==45), error("invalid certificate character")));
  c=eval(lines[1]);
  if(type(c)!="t_VEC" || Str(c)!=lines[1] || #c<1 || c[1][1]!=target,
    error("certificate is not for the specified target"));
  if(primecertisvalid(c)!=1, error("invalid ECPP witness"));
  print("PASS  ",file,"  ",#c," ECPP steps");
}

verifydomain() =
{
  my(p=0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFFFFFFBCC9C3);
  my(n=0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFE69EC6FC3772E851948FBC8B385EF3679802422C6D486BFB974EA2FBB99FC376D);
  my(hx=0x3B78CE563F89A0ED9414F5AA28AD0D96D6795F9C63);
  my(hy=0x18599790DDF47CD277312A7A74B75037F11680FA2089AC15D8DC1280CA520EE69055FBBAA49AEA07B1700D9DFE3A04EC525CDA6C78EF3BECB08576C515FD6BEA);
  my(gx=0xE936040319711F3EFFA3ECE2262425BFEC3B666E68CB2B8DF1215B1B59E7B0B51EFE32E6038AE61CCE3050E9CEC3C47D980E572318CF7912F75D0BAFDA7C4B8E);
  my(gy=0x775178E5DF139AF14C588739BD322108C0E0B400A2F8B5A2940A85B0A94EF9AB2E98B446B1BDB418388766D99CF7C58C13B017EF9A55B8AA313385138FD0B740);
  my(t=0x019613903C88D17AE6B704374C7A10C9867FDBDD392B7940458B15D04465C09257);
  my(e, g=[gx,gy], h=[hx,hy]);
  checkcert("certificates/p.pari",p);
  checkcert("certificates/n.pari",n);
  if(p!=2^512-2^64-4404797 || p+1-n!=t || t^2>4*p, error("field or trace"));
  if(hx<2^165 || hx>=2^166 || hy%2 || gy%2, error("generator convention"));
  e=ellinit([0,7],p);
  if(!ellisoncurve(e,g) || !ellisoncurve(e,h), error("point equation"));
  if(ellmul(e,h,2)!=g || ellmul(e,g,n)!=[0], error("point identity"));
  if(ellcard(e)!=n, error("group order"));
  print("PASS  G = 2H, nG = O, ellcard(E) = n, h = 1");
}

iferr(verifydomain(), err, print("FAIL  ",err); quit(1))
quit(0)
