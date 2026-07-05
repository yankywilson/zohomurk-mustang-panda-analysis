/*
   ZOHOMURK / SHARDLOADER — Mustang Panda (Earth Preta / TA416)
   Defensive detection. TLP:CLEAR. author: github.com/yankywilson
   Validate on your own corpus before production. Pair with behavioural Sigma.
*/

import "pe"

rule MustangPanda_SHARDLOADER_RC4
{
    meta:
        description = "SHARDLOADER loader - inline RC4 key + GetSPApp export"
        actor       = "Mustang Panda / Earth Preta / TA416"
        author      = "github.com/yankywilson"
        reference   = "docs/reverse-engineering/shardloader-zohomurk.md"
        hash        = "a43084f5af861f44c75c5273c779cb26d506cab6b51c33746626da504148a4ec"
        tag         = "NOVEL(key)"
        tlp         = "CLEAR"
    strings:
        $key   = "urt!@#ghsiet63540(mk)?78Xdesr*%rt$36" ascii
        $exp   = "GetSPApp" ascii
        $guard = { 80 3D ?? ?? ?? ?? 00 75 0C C6 05 ?? ?? ?? ?? 01 E8 }
    condition:
        uint16(0) == 0x5A4D and (pe.characteristics & pe.DLL)
        and ( $key or ($exp and $guard) )
}

rule MustangPanda_ZOHOMURK_ctxmui_build1
{
    meta:
        description = "ZOHOMURK ctxmui.dll - build 1 (ParseArgvA / Edge-themed)"
        actor       = "Mustang Panda / Earth Preta / TA416"
        author      = "github.com/yankywilson"
        hash        = "f2bed071676feb831ed460489643fd57f6c6c1e0d024a1ea447820276fb13828"
        tag         = "CORROBORATED"
        tlp         = "CLEAR"
    strings:
        $exp    = "CTXMUI_ParseArgvA" ascii
        $event  = "Local\\MS_Edge_Update_Task_Service_Sync" ascii wide
        $marker = "%s[cmd ok]" ascii
        $ua1    = "Zoho-C-Uploader/" ascii wide
        $ua2    = "Zoho-C-Downloader/" ascii wide
        $auth   = "Zoho-oauthtoken" ascii wide
    condition:
        uint16(0) == 0x5A4D and 3 of them
}

rule MustangPanda_ZOHOMURK_ctxmui_build2
{
    meta:
        description = "ZOHOMURK ctxmui.dll - build 2 (Zoho-themed)"
        actor       = "Mustang Panda / Earth Preta / TA416"
        author      = "github.com/yankywilson"
        hash        = "5f22ec5c14dfd47c92850a5fb3bd8e3754d538b8021b6238238e4020336cfb5c"
        imphash     = "5c3561878ba749648363ffd4499398b2"
        tag         = "NOVEL"
        tlp         = "CLEAR"
    strings:
        $e1     = "CTXMUI_FormatMessageW" ascii
        $e2     = "CTXMUI_InitCommonControlsLanguage" ascii
        $e3     = "CTXMUI_LoadResourceLibraryW" ascii
        $event  = "ZohoUsingUpdataAnyssAll_event" ascii wide
        $run    = "ZohoUsingUpdataAnyssAll_RunOnece" ascii wide
        $proj   = "Project5.dll" ascii
        $ua     = "Zoho-C-Uploader/2.0" ascii wide
    condition:
        uint16(0) == 0x5A4D and (pe.characteristics & pe.DLL)
        and ( pe.imphash() == "5c3561878ba749648363ffd4499398b2" or 3 of them )
}

rule MustangPanda_ZOHOMURK_author_markers
{
    meta:
        description = "ZOHOMURK builder/author markers - cross-build sibling hunt"
        actor       = "Mustang Panda / Earth Preta / TA416"
        author      = "github.com/yankywilson"
        tag         = "NOVEL"
        tlp         = "CLEAR"
    strings:
        $pdb   = "wqheriuwheriuhwieuhriqwheriuhqwieurhiquwehruehruheuuueeeeee2" ascii
        $seed1 = "iuwhediqwieqw" ascii
        $seed2 = "qwuieyoquihwidgqiuwhediqwieqw" ascii
        $proj  = "Project5.dll" ascii
        $run   = "RunOnece" ascii wide
    condition:
        uint16(0) == 0x5A4D and 2 of them
}
