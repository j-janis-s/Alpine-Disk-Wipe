#!/usr/bin/env python3
"""Sélection/exécution des moteurs de sanitisation - Disk Wipe Station 1.9.9.

Politique :
- ne jamais classer HDD/SSD à partir du seul bit Linux ROTA ;
- NVMe : Sanitize natif (Block Erase > Overwrite > Crypto Erase) ;
- SSD ATA/SATA : ATA Sanitize Block Erase si annoncé ET accessible ;
- HDD : nwipe DoD Short 3 passes + vérification finale ;
- média flash dont la purge native n'est pas accessible : REFUS en mode réel.
  Un écrasement LBA n'est pas présenté comme un effacement total des zones internes.
"""
import re, shutil, subprocess, time
from datetime import datetime
from pathlib import Path


def run(cmd, timeout=None):
    return subprocess.run(cmd, text=True, capture_output=True, timeout=timeout)


def _text(r):
    return (r.stdout or '') + '\n' + (r.stderr or '')


def _lsblk_transport(path):
    try:
        r=run(['lsblk','-dn','-o','TRAN',path], timeout=5)
        return (r.stdout or '').strip().splitlines()[0].strip().upper() if r.returncode == 0 and (r.stdout or '').strip() else 'INCONNU'
    except Exception:
        return 'INCONNU'


def classify_media(d):
    """Classification par preuves. Les preuves ATA/SMART priment sur ROTA."""
    name=(d.get('name') or '').lower()
    evidence=[]
    transport=_lsblk_transport(d['path'])
    if name.startswith('nvme'):
        return {'family':'NVME_SSD','technology':'SSD NVMe','native_interface':'NVMe',
                'connection':transport or 'NVME','confidence':'CONFIRMÉE',
                'evidence':['Nom de périphérique NVMe du noyau']}

    smart=run(['smartctl','-i',d['path']], timeout=15) if shutil.which('smartctl') else None
    smart_txt=_text(smart) if smart else ''
    smart_low=smart_txt.lower()
    smart_ssd=('rotation rate:' in smart_low and 'solid state device' in smart_low)
    if smart_ssd: evidence.append('SMART Rotation Rate = Solid State Device')
    if 'trim command:' in smart_low and 'available' in smart_low: evidence.append('SMART TRIM = disponible')

    hd_txt=''
    hd_ssd=False
    ata_device=False
    if shutil.which('hdparm'):
        try:
            h=run(['hdparm','-I',d['path']], timeout=15); hd_txt=_text(h); low=hd_txt.lower()
            ata_device=(h.returncode == 0 and ('ata device' in low or 'transport:' in low))
            hd_ssd=('nominal media rotation rate:' in low and 'solid state device' in low)
            if hd_ssd: evidence.append('ATA Nominal Media Rotation Rate = Solid State Device')
            if 'data set management trim supported' in low: evidence.append('ATA TRIM = supporté')
        except Exception:
            pass

    if smart_ssd or hd_ssd:
        native='SATA / ATA' if ata_device or 'sata' in smart_low else 'ATA/SATA probable'
        return {'family':'SATA_SSD','technology':'SSD','native_interface':native,
                'connection':transport,'confidence':'CONFIRMÉE','evidence':evidence,
                'smart_raw':smart_txt,'identify_raw':hd_txt}

    # Pour un HDD, on exige une indication positive ou, à défaut, ROTA=1 sans preuve flash.
    rotation_match=re.search(r'Rotation Rate:\s*([^\r\n]+)', smart_txt, re.I)
    if rotation_match and 'solid state' not in rotation_match.group(1).lower():
        evidence.append('SMART Rotation Rate = '+rotation_match.group(1).strip())
        return {'family':'HDD','technology':'HDD','native_interface':'SATA / ATA' if ata_device else 'Bloc',
                'connection':transport,'confidence':'CONFIRMÉE','evidence':evidence,
                'smart_raw':smart_txt,'identify_raw':hd_txt}
    if d.get('rotational') is True:
        evidence.append('Linux ROTA=1 (indice uniquement)')
        return {'family':'HDD','technology':'HDD probable','native_interface':'INCONNUE',
                'connection':transport,'confidence':'PROBABLE','evidence':evidence,
                'smart_raw':smart_txt,'identify_raw':hd_txt}
    if d.get('rotational') is False:
        evidence.append('Linux ROTA=0 (indice uniquement)')
        return {'family':'FLASH_UNKNOWN','technology':'Flash/SSD probable','native_interface':'INCONNUE',
                'connection':transport,'confidence':'PROBABLE','evidence':evidence,
                'smart_raw':smart_txt,'identify_raw':hd_txt}
    return {'family':'UNKNOWN','technology':'INCONNUE','native_interface':'INCONNUE',
            'connection':transport,'confidence':'INSUFFISANTE','evidence':evidence,
            'smart_raw':smart_txt,'identify_raw':hd_txt}


def media_family(d):
    return classify_media(d)['family']


def nvme_controller(path):
    m=re.match(r'(/dev/nvme\d+)(?:n\d+.*)?$', path)
    return m.group(1) if m else path


def _line_for(text, needle):
    return next((x for x in text.splitlines() if needle in x), '')


def nvme_caps(d):
    if not shutil.which('nvme'):
        return {'available':False,'reason':'nvme-cli absent'}
    ctrl=nvme_controller(d['path'])
    r=run(['nvme','id-ctrl',ctrl,'-H'])
    txt=_text(r); low=txt.lower()
    if r.returncode:
        return {'available':False,'reason':'NVMe Identify Controller impossible','raw':txt,'controller':ctrl}
    return {'available':True,'controller':ctrl,'raw':txt,
        'block':'block erase sanitize operation supported' in low and 'not supported' not in _line_for(low,'block erase sanitize operation'),
        'overwrite':'overwrite sanitize operation supported' in low and 'not supported' not in _line_for(low,'overwrite sanitize operation'),
        'crypto':'crypto erase sanitize operation supported' in low and 'not supported' not in _line_for(low,'crypto erase sanitize operation')}


def ata_caps(d, classification=None):
    """Capacités ATA SANITIZE annoncées + accessibilité non destructive du STATUS."""
    if not shutil.which('hdparm'):
        return {'available':False,'block':False,'crypto':False,'overwrite':False,
                'reason':'hdparm absent'}

    ident=run(['hdparm','-I',d['path']])
    ident_txt=_text(ident); low=ident_txt.lower()

    sanitize_advertised=('sanitize feature set' in low)
    block=('block_erase_ext command' in low)
    crypto=('crypto_scramble_ext command' in low)
    overwrite=('overwrite_ext command' in low or 'sanitize overwrite' in low)

    if not sanitize_advertised:
        return {'available':False,'block':False,'crypto':False,'overwrite':False,
                'advertised':False,'raw_identify':ident_txt,
                'reason':'ATA SANITIZE non annoncé par IDENTIFY DEVICE'}

    # hdparm Alpine affiche sa liste d'options avec une invocation sans argument.
    h=run(['hdparm']); helptext=_text(h)
    status_tool='--sanitize-status' in helptext
    block_tool='--sanitize-block-erase' in helptext
    crypto_tool='--sanitize-crypto-scramble' in helptext
    overwrite_tool='--sanitize-overwrite' in helptext

    if not status_tool:
        return {'available':False,'block':False,'crypto':False,'overwrite':False,
                'advertised':True,'tooling':False,'raw_identify':ident_txt,
                'raw_tool_help':helptext,
                'reason':'ATA SANITIZE annoncé, mais hdparm ne fournit pas --sanitize-status'}

    # Sonde non destructive : elle valide le passage de SANITIZE STATUS.
    st=run(['hdparm','--sanitize-status',d['path']])
    status_txt=_text(st); sl=status_txt.lower()
    bad=('not supported','invalid argument','input/output error',
         'inappropriate ioctl','sg_io: bad/missing sense data')
    accessible=(st.returncode == 0 and not any(x in sl for x in bad))

    return {
        'available':accessible,
        'advertised':True,
        'tooling':True,
        'status_probe':accessible,
        'block':bool(accessible and block and block_tool),
        'crypto':bool(accessible and crypto and crypto_tool),
        'overwrite':bool(accessible and overwrite and overwrite_tool),
        'raw_identify':ident_txt,'raw_tool_help':helptext,'raw_status':status_txt,
        'reason':'' if accessible else
            'ATA SANITIZE annoncé, mais la sonde non destructive --sanitize-status échoue via cette connexion'
    }


def ata_security_caps(d, classification=None):
    """Détecte ATA Security Erase sans modifier l'état de sécurité du disque.

    V1.9.9 considère Security Erase automatiquement viable uniquement sur une
    liaison ATA/SATA directe. Sur USB, le disque peut annoncer Security Erase,
    mais nous ne risquons pas de poser un mot de passe ATA à travers un pont
    dont le passage de la commande ERASE n'est pas prouvable sans destruction.
    """
    if not shutil.which('hdparm'):
        return {'advertised':False,'viable':False,'reason':'hdparm absent'}

    ident=run(['hdparm','-I',d['path']])
    txt=_text(ident); low=txt.lower()
    sec = low.split('security:',1)[1] if 'security:' in low else ''

    supported = bool(re.search(r'(?m)^\s+supported\s*$', sec))
    enabled = bool(re.search(r'(?m)^\s+enabled\s*$', sec)) and not bool(re.search(r'(?m)^\s+not\s+enabled\s*$', sec))
    locked = bool(re.search(r'(?m)^\s+locked\s*$', sec)) and not bool(re.search(r'(?m)^\s+not\s+locked\s*$', sec))
    frozen = bool(re.search(r'(?m)^\s+frozen\s*$', sec)) and not bool(re.search(r'(?m)^\s+not\s+frozen\s*$', sec))
    enhanced = 'supported: enhanced erase' in sec
    connection=(classification or {}).get('connection') or _lsblk_transport(d['path'])
    direct = connection.upper() in ('SATA','ATA')

    viable = supported and direct and not enabled and not locked and not frozen
    if not supported:
        reason='ATA Security Erase non annoncé'
    elif not direct:
        reason='ATA Security Erase annoncé, mais non automatisé via pont '+connection+' (risque de verrouillage si la séquence est interrompue)'
    elif frozen:
        reason='ATA Security Erase annoncé mais disque FROZEN'
    elif enabled or locked:
        reason='ATA Security déjà activé/verrouillé : intervention manuelle requise'
    else:
        reason=''

    return {
        'advertised':supported,'enhanced':enhanced,'enabled':enabled,
        'locked':locked,'frozen':frozen,'direct_connection':direct,
        'viable':viable,'connection':connection,'raw_identify':txt,'reason':reason
    }

def choose_plan(d):
    """Sélectionne la meilleure méthode sûre disponible, puis descend en fallback."""
    c=classify_media(d); fam=c['family']
    base={'family':fam,'classification':c}

    if fam == 'HDD':
        return {**base,'engine':'nwipe','method':'DoD Short (3 passes) + vérification finale',
                'assurance':'CLEAR',
                'reason':'HDD magnétique : écrasement complet des LBA + vérification finale',
                'selection_chain':['HDD magnétique -> nwipe DoD Short']}

    if fam == 'NVME_SSD':
        caps=nvme_caps(d)
        if caps.get('block'):
            return {**base,'engine':'nvme','action':'block',
                    'method':'NVMe Sanitize - Block Erase','assurance':'PURGE',
                    'caps':caps,'selection_chain':['NVMe Sanitize Block Erase : VALIDÉ']}
        if caps.get('overwrite'):
            return {**base,'engine':'nvme','action':'overwrite',
                    'method':'NVMe Sanitize - Overwrite','assurance':'PURGE',
                    'caps':caps,'selection_chain':['NVMe Block Erase : indisponible',
                                                  'NVMe Sanitize Overwrite : VALIDÉ']}
        if caps.get('crypto'):
            return {**base,'engine':'nvme','action':'crypto',
                    'method':'NVMe Sanitize - Crypto Erase','assurance':'PURGE',
                    'caps':caps,'selection_chain':['NVMe Block Erase : indisponible',
                                                  'NVMe Overwrite : indisponible',
                                                  'NVMe Crypto Erase : VALIDÉ']}
        # Fallback demandé : écrasement LBA, explicitement classé CLEAR.
        return {**base,'engine':'nwipe','method':'DoD Short (3 passes) + vérification finale',
                'assurance':'CLEAR','caps':caps,
                'warning':'Aucune commande NVMe Sanitize exploitable. Fallback par écrasement LBA : les zones internes non adressables ne sont pas garanties.',
                'selection_chain':['NVMe Sanitize : indisponible/non exploitable',
                                   'Fallback nwipe DoD Short : SÉLECTIONNÉ']}

    if fam == 'SATA_SSD':
        san=ata_caps(d,c)
        sec=ata_security_caps(d,c)

        # Priorité : mécanisme ATA Sanitize moderne. Block Erase est notre
        # action de référence lorsqu'elle est annoncée et que STATUS traverse.
        if san.get('block'):
            return {**base,'engine':'ata','action':'block',
                    'method':'ATA Sanitize - Block Erase','assurance':'PURGE',
                    'caps':san,'security_caps':sec,
                    'selection_chain':['ATA Sanitize Block Erase : VALIDÉ']}

        # Deuxième famille : ATA Security Erase, uniquement sur liaison directe
        # et dans un état non frozen/non enabled/non locked.
        if sec.get('viable') and sec.get('enhanced'):
            return {**base,'engine':'ata_security','action':'enhanced',
                    'method':'ATA Security - Enhanced Security Erase','assurance':'PURGE',
                    'caps':san,'security_caps':sec,
                    'selection_chain':['ATA Sanitize Block Erase : indisponible/non validé',
                                       'ATA Enhanced Security Erase : VALIDÉ (liaison directe)']}
        if sec.get('viable'):
            return {**base,'engine':'ata_security','action':'standard',
                    'method':'ATA Security - Security Erase','assurance':'PURGE',
                    'caps':san,'security_caps':sec,
                    'selection_chain':['ATA Sanitize Block Erase : indisponible/non validé',
                                       'ATA Security Erase : VALIDÉ (liaison directe)']}

        # Dernier recours : DoD Short. C'est un CLEAR logique, pas l'équivalent
        # d'une purge native d'un SSD.
        reasons=[]
        if san.get('reason'): reasons.append('Sanitize: '+san['reason'])
        if sec.get('reason'): reasons.append('Security: '+sec['reason'])
        return {**base,'engine':'nwipe',
                'method':'DoD Short (3 passes) + vérification finale',
                'assurance':'CLEAR','caps':san,'security_caps':sec,
                'warning':'Aucune purge ATA native suffisamment sûre/utilisable. Fallback par écrasement LBA ; wear-leveling/remappage interne non couverts. '
                          + ' | '.join(reasons),
                'selection_chain':['ATA Sanitize Block Erase : indisponible/non validé',
                                   'ATA Security Erase : indisponible/non validé',
                                   'Fallback nwipe DoD Short : SÉLECTIONNÉ']}

    return {**base,'engine':'refuse','method':'Aucune méthode automatique sûre',
            'assurance':'REFUS',
            'warning':'Type de média insuffisamment déterminé : refus de toute opération destructive.',
            'selection_chain':['Classification insuffisante -> REFUS']}

def execute_native(plan, d, logfile):
    start=datetime.now(); lines=[]; final_evidence='NON DISPONIBLE'
    def log(s):
        lines.append(f"{datetime.now().isoformat()} {s}")
        logfile.write_text('\n'.join(lines)+'\n',encoding='utf-8'); print(s,flush=True)
    log(f"[SANITIZE] {plan['method']} sur {d['path']}"); log('[SANITIZE] NE PAS DÉBRANCHER LE SUPPORT.')
    rc=1; status='INCONNU'; raw=''
    if plan['engine']=='ata':
        cmd=['hdparm','--yes-i-know-what-i-am-doing','--sanitize-block-erase',d['path']]
        log('[COMMANDE] '+' '.join(cmd)); r=run(cmd); raw+=_text(r); rc=r.returncode; log(raw.strip() or f'Commande initiale rc={rc}')
        if rc==0:
            while True:
                time.sleep(5); s=run(['hdparm','--sanitize-status',d['path']]); t=_text(s); raw+='\n'+t; low=t.lower()
                print('[STATUT ATA] '+' | '.join(x.strip() for x in t.splitlines() if x.strip())[-220:],flush=True)
                if 'completed without error' in low or ('sanitize idle' in low and 'failed' not in low):
                    rc=0; status='RÉUSSI'
                    final_evidence=next((x.strip() for x in t.splitlines() if 'completed without error' in x.lower()), 'Sanitize Idle - aucune erreur signalée')
                    break
                if 'failed' in low or s.returncode!=0: rc=1; status='ÉCHEC'; break
    elif plan['engine']=='ata_security':
        # Mot de passe temporaire dérivé de l'identité : connu du journal de
        # l'opération en cas de récupération. Cette branche n'est sélectionnée
        # automatiquement que sur SATA/ATA direct et état Security sain.
        ident=(d.get('serial') or d.get('wwn') or 'DISK')
        password=('DWS-' + re.sub(r'[^A-Za-z0-9]','',ident))[:30]
        enhanced=(plan.get('action') == 'enhanced')

        setcmd=['hdparm','--user-master','u','--security-set-pass',password,d['path']]
        eraseopt='--security-erase-enhanced' if enhanced else '--security-erase'
        erasecmd=['hdparm','--user-master','u',eraseopt,password,d['path']]

        log('[ATA SECURITY] Pose du mot de passe temporaire avant effacement.')
        r=run(setcmd); raw+=_text(r)
        if r.returncode != 0:
            rc=r.returncode; status='ÉCHEC'
            log('[ATA SECURITY] SECURITY SET PASSWORD a échoué.')
        else:
            log('[ATA SECURITY] Mot de passe temporaire posé ; lancement de l’effacement.')
            r=run(erasecmd); raw+='\n'+_text(r); rc=r.returncode
            if rc == 0:
                # Après réussite, IDENTIFY doit montrer Security non enabled/non locked.
                chk=run(['hdparm','-I',d['path']]); ct=_text(chk); raw+='\n'+ct
                sec=ct.lower().split('security:',1)[1] if 'security:' in ct.lower() else ''
                still_enabled=(bool(re.search(r'(?m)^\s+enabled\s*$',sec))
                               and not bool(re.search(r'(?m)^\s+not\s+enabled\s*$',sec)))
                still_locked=(bool(re.search(r'(?m)^\s+locked\s*$',sec))
                              and not bool(re.search(r'(?m)^\s+not\s+locked\s*$',sec)))
                if chk.returncode == 0 and not still_enabled and not still_locked:
                    status='RÉUSSI'
                    final_evidence='ATA Security Erase terminé ; Security = not enabled / not locked'
                else:
                    rc=1; status='ÉCHEC'
                    log('[ATA SECURITY] Contrôle final de l’état Security non concluant.')
            else:
                # Tentative de récupération : si le disque est encore enabled
                # et non locked, retirer le mot de passe avec celui que nous connaissons.
                log('[ATA SECURITY] ERASE a échoué ; tentative de retrait sécurisé du mot de passe temporaire.')
                dis=run(['hdparm','--user-master','u','--security-disable',password,d['path']])
                raw+='\n'+_text(dis)
                status='ÉCHEC'
    elif plan['engine']=='nvme':
        amap={'block':'0x02','overwrite':'0x03','crypto':'0x04'}; ctrl=plan.get('caps',{}).get('controller') or nvme_controller(d['path'])
        cmd=['nvme','sanitize',ctrl,'--sanact='+amap[plan['action']]]
        log('[COMMANDE] '+' '.join(cmd)); r=run(cmd); raw+=_text(r); rc=r.returncode; log(raw.strip() or f'Commande initiale rc={rc}')
        if rc==0:
            while True:
                time.sleep(5); s=run(['nvme','sanitize-log',ctrl,'-H']); t=_text(s); raw+='\n'+t; low=t.lower()
                print('[STATUT NVMe] '+' | '.join(x.strip() for x in t.splitlines() if x.strip())[-220:],flush=True)
                if 'most recent sanitize operation completed successfully' in low or 'sanitize operation completed successfully' in low:
                    rc=0; status='RÉUSSI'
                    final_evidence=next((x.strip() for x in t.splitlines() if 'completed successfully' in x.lower()), 'NVMe Sanitize completed successfully')
                    break
                if 'most recent sanitize operation failed' in low or 'sanitize operation failed' in low or s.returncode!=0: rc=1; status='ÉCHEC'; break
    end=datetime.now(); elapsed=(end-start).total_seconds()
    logfile.write_text('\n'.join(lines)+'\n\n--- SORTIES/STATUTS BRUTS ---\n'+raw,encoding='utf-8')
    return {'success':rc==0 and status=='RÉUSSI','rc':rc,'status':status,'elapsed_seconds':elapsed,
            'method':plan['method'],'assurance':plan['assurance'],'raw':raw,
            'started_at':start.isoformat(),'ended_at':end.isoformat(),'final_evidence':final_evidence}


def pdf_escape(s):
    return str(s).replace('\\','\\\\').replace('(','\\(').replace(')','\\)').replace('\r',' ')


def simple_pdf(path,title,lines):
    wrapped=[]
    for line in [title,'']+list(lines):
        text=str(line)
        while len(text)>95: wrapped.append(text[:95]); text=text[95:]
        wrapped.append(text)
    ops=['BT','/F1 11 Tf','50 790 Td','14 TL']; first=True
    for line in wrapped[:52]:
        if not first: ops.append('T*')
        ops.append(f'({pdf_escape(line)}) Tj'); first=False
    ops.append('ET'); stream='\n'.join(ops).encode('latin-1','replace'); objs=[]
    objs.append(b'<< /Type /Catalog /Pages 2 0 R >>'); objs.append(b'<< /Type /Pages /Kids [3 0 R] /Count 1 >>')
    objs.append(b'<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Resources << /Font << /F1 5 0 R >> >> /Contents 4 0 R >>')
    objs.append(b'<< /Length '+str(len(stream)).encode()+b' >>\nstream\n'+stream+b'\nendstream'); objs.append(b'<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>')
    data=bytearray(b'%PDF-1.4\n'); offsets=[0]
    for i,o in enumerate(objs,1): offsets.append(len(data)); data+=f'{i} 0 obj\n'.encode()+o+b'\nendobj\n'
    xref=len(data); data+=f'xref\n0 {len(objs)+1}\n'.encode()+b'0000000000 65535 f \n'
    for off in offsets[1:]: data+=f'{off:010d} 00000 n \n'.encode()
    data+=f'trailer\n<< /Size {len(objs)+1} /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF\n'.encode(); path.write_bytes(data)
