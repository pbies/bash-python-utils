#!/usr/bin/env python3

# Identify which coin each Berkeley DB wallet.dat in a folder belongs to.
# Pure Python BDB page reader: bsddb3 is not required, files are opened read-only.
# Usage: python wallet_coin_id.py <folder> [output_file]

import collections
import datetime
import hashlib
import os
import re
import struct
import sys

from tqdm import tqdm

tqdm.monitor_interval = 0  # no tqdm monitor thread: strictly one thread

BTREE_MAGIC = 0x053162
SQLITE_MAGIC = b'SQLite format 3\x00'
P_OVERFLOW = 7
P_LBTREE = 5
CHUNK = 4 * 1024 * 1024
OVERLAP = 256
MAX_ITEM = 64 * 1024 * 1024
B58 = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz'
B58_MAP = {c: i for i, c in enumerate(B58)}
BECH32_CHARS = set('qpzry9x8gf2tvdw0s3jn54khce6mua7l')

# Coin, genesis hash, address version bytes (hex: P2PKH, P2SH...), bech32 prefix.
# Values taken from chainparams of each coin. For coins sharing one genesis the original chain is first.
COINS = [
	('BTC (Bitcoin)', '000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f', '00 05', 'bc'),
	('BTG (Bitcoin Gold)', '000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f', '26 17', 'btg'),
	('BCA (Bitcoin Atom)', '000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f', '17 0a', 'bca'),
	('LTC (Litecoin)', '12a765e31ffd4059bada1e25190f6e98c99d9714d334efa41a195a7e7e04bfe2', '30 05 32', 'ltc'),
	('FTC (Feathercoin)', '12a765e31ffd4059bada1e25190f6e98c99d9714d334efa41a195a7e7e04bfe2', '0e 05', 'fc'),
	('DOGE (Dogecoin)', '1a91e3dace36e2be3bf030a65679fe821aa1d6ef92e7c9902eb318182c355691', '1e 16', ''),
	('DASH (Dash)', '00000ffd590b1485b3caadc19b22e6379c733355108f107a430458cdf3407ab6', '4c 10', ''),
	('ZEC (Zcash)', '00040fe8ec8471911baa1db1266ea15dd06b4a8a5c453883c000b031973dce08', '1cb8 1cbd', ''),
	('ZCL (Zclassic)', '0007104ccda289427919efc39dc9e4d499804b7bebc22df55f8b834301260602', '1cb8 1cbd', ''),
	('ZEN (Horizen)', '0007104ccda289427919efc39dc9e4d499804b7bebc22df55f8b834301260602', '2089 2096', ''),
	('KMD (Komodo)', '027e3758c3a65b12aa1046462b486d0a63bfa1beae327897f56c5cfb7daaae71', '3c 55', ''),
	('DGB (DigiByte)', '7497ea1b465eb39f1c8f507bc877078fe016d6fcb6dfad3a64c98dcc6e1e8496', '1e 05 3f', 'dgb'),
	('RVN (Ravencoin)', '0000006b444bc2f2ffe627be9d9e7e7a0730000870ef6eb6da46c8eae389df90', '3c 7a', ''),
	('PPC (Peercoin)', '0000000032fe677166d54963b62a4677d8957e87c508eaa4fd7eb1c880cd27e3', '37 75', 'pc'),
	('NMC (Namecoin)', '000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770', '34 0d', 'nc'),
	('NVC (Novacoin)', '00000a060336cbb72fe969666d337b87198b1add2abaa59cca226820b32933a4', '08 14', ''),
	('VTC (Vertcoin)', '4d96a915f49d40b1e5c2844d1ee2dccb90013a990ccea12c492d22110489f0c4', '47 05', 'vtc'),
	('VIA (Viacoin)', '4e9b54001f9976049830128ec0331515eaabe35a70970d79971da1539a400ba1', '47 21', 'via'),
	('PIVX (PIVX)', '0000041e482b9b9691d98eefb48473405c0b8ec31b76df3797c74a78680ef818', '1e 0d', ''),
	('XVG (Verge)', '00000fc63692467faeb20cdb3b53200dc601d75bdfa1001463304cc790d77278', '1e 21', 'vg'),
	('MONA (Monacoin)', 'ff9f1c0116d19de7c9963845e129f9ed1bfc0b376eb54fd7afa42e0d418c8bb6', '32 05 37', 'mona'),
	('GRS (Groestlcoin)', '00000ac5927c594d49cc0bdb81759d0da8297eb614683d3acb62f0703b639023', '24 05', 'grs'),
	('SYS (Syscoin)', '0000022642db0346b6e01c2a397471f4f12e65d4f4251ec96c1f85367a61a7ab', '3f 05', 'sys'),
	('QTUM (Qtum)', '000075aef83cf2853580f8ae8ce6f8c3096cfa21d98334d6e3f95e5582ed986c', '3a 32', 'qc'),
	('FIRO (Firo/Zcoin)', '4381deb85b1b2c9843c222944b616d997516dcbd6a964e1eaf0def0830695233', '52 07', ''),
	('RDD (Reddcoin)', 'b868e0d95a3c3c0e0dadc67ee587aaf9dc8acbf99e3b4b3110fad4eb74c1decc', '3d 05', 'rdd'),
	('BLK (Blackcoin)', '000001faef25dec4fbcf906e6242621df2c183bf232f263d0ba5b101911e4563', '19 55', 'blk'),
	('NAV (Navcoin)', '00006a4e3e18c71c6d48ad6c261e2254fa764cf29607a4357c99b712dfbb8e6a', '35 55', ''),
	('BTX (Bitcore)', '604148281e5c4b7f2487e5d03cd60d8e6f69411d613f6448034508cea52e9574', '03 7d', 'btx'),
	('EFL (e-Gulden)', '6d39f28ad01a7edd3e2374b355cf8c7f8dbc1c5e4596ad3642fa6d10c2599217', '30 05', ''),
	('EMC (Emercoin)', '00000000bcccd459d036a588d1008fce8da3754b205736f32ddfd35350e84c2d', '21 5c', 'em'),
	('ONION (DeepOnion)', '000004e29458ef4f2e0abab544737b07344e6ff13718f7c2d12926166db07b5e', '1f 4e', 'dpn'),
	('BTC testnet3', '000000000933ea01ad0ee984209779baaec3ced90fa3f408719526f8d77f4943', '6f c4', 'tb'),
	('BTC signet', '00000008819873e925422c1ff0f99f7cc9bbb232af63a077a480a3633bee1ef6', '6f c4', 'tb'),
	('BTC regtest', '0f9188f13cb7b2c71f2a335e3a4fc328bf5beb436012afca590b1a11466e2206', '6f c4', 'bcrt'),
	('LTC testnet', '4966625a4b2851d9fdee139e56211a0d88575f59ed816ff5e6a63deb4e3e29a0', '6f c4 3a', 'tltc'),
	('LTC regtest', '530827f38f93b43ed12af0b3ad25a288dc02ed74d6d7857862df51fc56c416f9', '6f c4 3a', 'rltc'),
	('DOGE testnet', 'bb0a78264637406b6360aad926284d544d7049f45189db5664f3c4d07350559e', '71 c4', ''),
	('DASH testnet', '00000bafbc94add76cb75e2ec92894837288a481e5c005f6563d91623bf8bc2c', '8c 13', ''),
	('ZEC testnet', '05a60a92d99d85997cce3b87616c089f6124d7342af37106edc76126334a2c38', '1d25 1cba', ''),
	('DVC (DevCoin)', '0000000062558fec003bcbf29e915cddfc34fa257dc87573f28e4520d1c7c11e', '00', ''),
	# from ufasoft/coin coin-chains.xml; EAC and MAX address versions corrected from the source of each coin
	('EAC (EarthCoin)', '21717d4df403301c0538f1cb9af718e483ad06728bbcd8cc6c9511e2f9146ced', '5d 05 21', 'eac'),
	('IXC (iXcoin)', '0000000001534ef8893b025b9c1da67250285e35c9f76cae36a4904fdf72c591', '8a 05', ''),
	('XPM (Primecoin)', '963d17ba4dc753138078a2f56afb3af9674e2546822badff26837db9a0152106', '17 53', ''),
	('PTS (ProtoShares)', '000fdcd47b7e75a46a2aded5f3335c90eb2224e01ab19ec64ffdd1b437d7b8c0', '38 05', ''),
	('TRC (TerraCoin)', '00000000804bbc6a621a9dbb564ce469f492e1ccf2d70f8a6b241e26a277afa2', '00 05', ''),
	('MTC (MetisCoin)', '00000bf4f1158945f88cc568fb916a448a211a3e4ffcbf8c199baaea45a904ca', '32 09', ''),
	('MAX (MaxCoin)', '0000002d0f86558a6e737a3a351043ee73906fe077692dfaa3c9328aaca21964', '6e 70', ''),
	('GRS testnet', '000000ffbb50fc9898cdd36ec163e6ba23230164c0052a28876255b7dcf2cd36', '6f c4', 'tgrs'),
	('HUC (Huntercoin)', '00000000db7eb7a9e1a06cf995363dcdc4c28e8ae04827a961942657db9a1631', '28', ''),
	('SRC (SecureCoin)', '0000047462b7a97ff0e85630d00e57352d98ab4c17156273f22415fe8d78a104', '7d 09', ''),
	# from dan-da/coinparams; values of AIB, BCI, BOAT, GLD, PART, STRAT corrected from the source of each coin
	('$PAC (PACcoin)', '00000354655ff039a51273fe61d3b493bd2897fe6c16f732dbc4ae19f04b789e', '37 0a', ''),
	('1337 (Elite)', '000004611c87517dfd29fe7f34bd6da2e1ad3d305ac12afe80a3229069390f68', '30 1c', ''),
	('42 (42-coin)', '000004cf6cc5eec2d2d564fa45c26278ed72014822a601c1ff02cd84d0ef63be', '08 14', ''),
	('ABJC (Abjcoin Commerce)', '000003082798cb529e90c7f9944dbf263007c349f6fd7d548f8eddcbfde3489d', '17 55', ''),
	('ACC (AdCoin)', '6da2f2ef5b0f62c0717dbbd687826b0e9e6fe08cf0c61c8f40173efadd49a9f9', '17 05', ''),
	('ACES (Aces)', '000005653beb1e6540e83b43c21127ec6ff15e73e57ffa1f0c87c023bb134c33', '17 55', ''),
	('ACP (AnarchistsPrime)', '000000008afd70438709390e1a1b4e64c81437ffb244d785b7d6029d7b1ac95e', '00 05', ''),
	('ADC (AudioCoin)', '000003d9347a2ed183e9167c5e3d6932530886401bd7769b991c40e6962f85d6', '17 7d', ''),
	('ADZ (Adzcoin)', '00000f27bd42306ee2f582232a7fce3815c32a1f950d6d7f52ad2bbc560c2e66', '14 05', ''),
	('AIB (Advanced Internet Blocks)', '062550537871c387faaa5cd91bb8a2cf4b67d3a4ec816799ecc1f5cb7fd54bcc', '17 05', ''),
	('ALL (Allion)', '0000007712af1202c5d79cc2db4389dfafee039f8ecd5b099f4c4443c2da61e6', '1a 08', ''),
	('ALQO (ALQO)', '000006680a85db563f3a849c77e02a8c860068474ab2c5495cc24a2204727b62', '17 10', ''),
	('AMMO (Ammo Reloaded)', '0000022b2e357af0d19792b48873442952ac8bf314a992bec0cf897b01e7da79', '0e 1e', ''),
	('AMS (AmsterdamCoin)', '0000016c5074e3a3d7df0c9b9cdc38ef6a72be36c4a3a0233a564533120957f5', '17 0d', ''),
	('ANI (Animecoin)', '0000099acc274b7b403a828238bad69414e03a1a51b297a250c0a0da8a337840', '17 09', ''),
	('ANTX (Antimatter)', '000009964453428b6f9ca4f20daa0691c3435f7572d53124579039dd33b1c299', '4b 55', ''),
	('APR (APR Coin)', '000003ae9a3767e1a412e8ac769a4e99a7a1ca3cf2848c9e5abe1ea2fef8a2fd', '0c 06', ''),
	('ARB (ARbit)', '00000d63e8cf1f6894a67eb143655fba6c6fda0cfb6c066e38acc908ca38162d', '17 1c', ''),
	('ARC (Advanced Technology Coin)', '00000f39e7fdff2d6025511f525bf1dce2f705c15d098d7f31c824a1785a254a', '17 08', ''),
	('ARCO (AquariusCoin)', '00000393a7de08ce23b3882ae7b5c1567e83bda4849ed24b52610a9b2541c6c9', '17 05', ''),
	('ARG (Argentum)', '88c667bc63167685e4e4da058fffdfe8e007e5abffd6855de52ad59df7bb0bb2', '17 05', ''),
	('ASAFE2 (AllSafe)', '000002fb73d5d11d2ca0f931baecd9bdd912d1aa38c6f8e41376dd41ace32713', '17 55', ''),
	('ATC (Arbitracoin)', '000002ebbd06d189fff6768e89abf3ea66ab837c706f061b26d97ff3d1a9e179', '17 05', ''),
	('AU (AurumCoin)', '0000000040a867146dcc50bee85f69ac20addc33080c2a769c01200920251955', '00 05', ''),
	('AUR (Auroracoin)', '2a8e100939494904af825b488596ddd536b3a96226ad02e0f7ab7ae472b27a8e', '17 05', ''),
	('AV (AvatarCoin)', '000002cd57a4b76ce5426f3af4f7ddce7d158d89eee3ce470b3a368daa30386f', '17 29', ''),
	('AXIOM (Axiom)', '75687e926dd7611f320a99144869f1e281e275b306c634e285e780f1440a0064', '17 55', ''),
	('BAY (BitBay)', '0000075685d3be1f253ce777174b1594354e79954d2a32a6f77fe9cba00e6467', '19 55', ''),
	('BCC (BitConnect)', '00000d3bd95c47fa17c47e1e2732d7072a6c4014a2fa93873124418a8fd9a300', '12 55', ''),
	('BCF (Bitcoin Fast)', '0000056ae1a4b604b1f71b5436f3f22775429c03f29a9786e5e33fc104041b46', '19 08', ''),
	('BCI (Bitcoin Interest)', '000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f', '66 17', ''),
	('BCI (Bitcoin Interest)', '00000d74c4f0d40f1bc6c269081440297f72939b13faaec052023e3899f59078', '66 17', ''),
	('BCO (BridgeCoin)', '6515ba86f08c652e0eb53e1b789102d3499b59c08b8421582a822d55ac17ab6e', '1b 05', ''),
	('BENJI (BenjiRolls)', '4deb54e42ec54fc20c975c3ab122cdd9655bc90d3c64c99d851300ae7dd629ae', 'ff fd', ''),
	('BERN (BERNcash)', '3a787ca8cd2114c31b9094d729e4d8485b23ce04e57b5528c18e98e31d17dead', '19 55', ''),
	('BIO (BioCoin)', '000009038d39a5ecfecf6a15cc7c49ff3c7bc0b23f8115902a9c0f3c9f72e9b9', '19 14', ''),
	('BIOB (BioBar)', '0000007dda5d2d1547f9247ff7863529cf12825cc866517534ac680b3a00b850', '19 32', ''),
	('BIRDS (Birds)', '000007620092fb7eeeb238e94604713d1de6f39c1feb5c84214a0acbbd943bc1', '19 55', ''),
	('BITG (Bitcoin Green)', '000008467c3a9c587533dea06ad9380cded3ed32f9742a6c0c1aebc21bf2bc9b', '26 06', ''),
	('BITOK (Bitok)', '00000a8f7dc0e4df283e6192ceeec9dc5d10f8dc73f1a97c4a1618b4b0fa31d0', '19 bf', ''),
	('BITS (Bitstar)', '3bac216bbdf5b02ef8f8d43e9ee2fb28eef38e1e47bcb271ee81780445e2ca30', '19 08', ''),
	('BLAZR (BlazerCoin)', '1040a19e0803e77f56662a6e6feb76c1edc690bbab90caf5fa36189e7ab6ba2c', '19 7d', ''),
	('BLOCK (Blocknet)', '00000eb7919102da5a07dc90905651664e6ebf0811c28f06573b9a0fd84ab7b8', '1a 1c', ''),
	('BLU (BlueCoin)', 'dff2c9d2f60f1b9cd955b64639000159b444f2df71a66bf455cee071653f8de2', '1a 1c', ''),
	('BOAT (BOAT)', '0000003835d411ea0ca65ac68ac08608c5c0212ea65ff57b2762ad8a052dbb3c', '19 32', ''),
	('BOLI (Bolivarcoin)', '00000e4fc293a1912b9d73cbb8d8f7270007a7d84382f1370661e65d5d57b1f6', '55 05', ''),
	('BRO (Bitradio)', '00000e54a9606e655b0093dff041d471fb46d913f979f0e79d4fafc944a214a9', '1a 66', ''),
	('BSC (BowsCoin)', '00000a97cc51c61ef0212cd2113603c96c72ea9e1a30e72d15da1297890c64d3', '19 05', ''),
	('BSD (BitSend)', '0000012e1b8843ac9ce8c18603658eaf8895f99d3f5e7e1b7b1686f35e3c087a', '66 05', ''),
	('BSR (BitSoar)', '00000e7fd05283b85e11077f45e7b515df83a4af03b9ae2c5ad87427c1d49281', '1a 05', ''),
	('BSTY (GlobalBoost-Y)', '2e28050194ad73f2405394d2f081361a23c2df8904ec7f026a018bbe148d5adf', '4d 8b', ''),
	('BTA (Bata)', 'b4bee36fd54a6176fd832f462641415c142d50e4b378f71c041870c2b1186bc8', '19 05', ''),
	('BTB (BitBar)', '00000b03a8fb08c5fc7c876f73c224a964ed79f71276694c3c0a6d288ae57fc3', '19 1e', ''),
	('BTCD (BitcoinDark)', '0000044966f40703b516c5af180582d53f783bfd319bb045e2dc3e05ea695d46', '3c 55', ''),
	('BTCP (Bitcoin Private)', '0007104ccda289427919efc39dc9e4d499804b7bebc22df55f8b834301260602', '1325 13af', ''),
	('BTCR (Bitcurrency)', '000008764d5c635c287151cabaa066526f6aac5ac885b46f4183f8c1b7c357d4', '19 08', ''),
	('BTCZ (BitcoinZ)', 'f499ee3d498b4298ac6a64205b8addb7c43197e2a660229be65db8a4534d75c1', '1cb8 1cbd', ''),
	('BTDX (Bitcloud)', '000002d56463941c20eae5cb474cc805b646515d18bc7dc222a0885b206eadb0', '19 05', ''),
	('BTGEM (Bitgem)', '00000b91c4ef8fd7e86329e11cff7f03c96208dac5c057b3fa6877b9fbd97c74', '62 08', ''),
	('BUB (Bubble)', '000002adb9be617747c9473829522ff84bd1ce5ed6ee943553a42ca64e9c2928', '35 05', ''),
	('BUMBA (BumbaCoin)', '00000e2781c9a29cbd75ee5a69394a950fc72276236d28e04f36d24034a293ae', '19 1c', ''),
	('BUZZ (BuzzCoin)', '00000ed9b0a3e9ac0424573f83b2c36c89db5d03d69bc95b15fe4df990ae478b', '19 55', ''),
	('BWK (Bulwark)', '0000068e7ab8e264f6759d2d81b29e8b917c10b04db47a9a0bb3cba3fba5d574', '55 12', ''),
	('CANN (CannabisCoin)', '00000a10f7ce671e773330376ce892a6c0b93fbc05553ebbf659b11e3bf9188d', '1c 05', ''),
	('CARBON (Carboncoin)', 'a94f1aae8c409a0bd1e53cbca92d7e506b61c51d955cf56f76da501718d48d6c', '2f 05', ''),
	('CAT (Catcoin)', 'bc3b4ec43c4ebb2fef49e6240812549e61ffa623d9418608aa90eaad26c96296', '15 58', ''),
	('CAZ (Cazcoin)', '000008fef3a083a36208f4bcf73811d225bf70c0c25fced32b0e457ca75eab59', '1c 2b', ''),
	('CBX (Bullion)', '000002655a721555160ea9bcb1072faf63ff0c8dffed173d60b1d3556a134dc1', '0b 08', ''),
	('CHAN (ChanCoin)', '72c18e80787d961e92bc4bd508dbe7d7c5189794d449a6a58853f4e032b4831c', '1c 05', ''),
	('CHEAP (Cheapcoin)', '062456fe2c6e55ccfe2bf0f84d91cf3bbafbcc5d101d8763129cd278f784951b', '2d 8e', ''),
	('CHESS (ChessCoin)', '0000048f94311e912681a9a25eb553e4a4d1703689c5f9a264c7b07245c7ff1f', '1c 55', ''),
	('CHIPS (CHIPS)', '0000006e75f6aa0efdbf7db03132aa4e4d0c84951537a6f5a7c39a0a9d30e1e7', '3c 55', ''),
	('CJ (Cryptojacks)', '000004611c87517dfd29fe7f34bd6da2e1ad3d305ac12afe80a3229069390f68', '1c 55', ''),
	('CLAM (Clams)', '00000c3ce6b3d823a35224a39798eca9ad889966aeb5a9da7b960ffb9869db35', '89 0d', ''),
	('CLUB (ClubCoin)', '000001768b08da66b92dede0ea8e7dcb97424f93d7ac2ac59e7a6cf98f20615a', '1c 55', ''),
	('CMPCO (CampusCoin)', '2cadd7467aa4ca55a8be084aa8779da4f250981cbd7a7e377a4502bb58e5578b', '1c 05', ''),
	('CNNC (Cannation)', '00000fc248c48d26e8777d9531d501d5ee1ec4d51da539fc4c2ecfff706418be', '1c 55', ''),
	('CNX (Cryptonex)', '00000e20f302fba484374f33aedf9cd4a20073de7e7ac4bdfe473e060c2d11b3', '26 55', ''),
	('COLX (ColossusXT)', 'a0ce8206c908357008c1b9a8ba2813aff0989ca7f72d62b14e652c55f02b4f5c', '1e 0d', ''),
	('CON (PayCon)', '00000174b4ac95cc6334f5fe62e951dda9fcf930601df174f2940d990aa1a563', '37 08', ''),
	('CPC (Capricoin)', '00000d23fa0fc52c90893adb1181c9ddffb6c797a3e41864b9a23aa2f2981fe3', '1c 23', ''),
	('CRAVE (Crave)', '7084c9af2c34a1179522d71ceaef27d87855365793ed9c9dd47ff4f8721462c1', '46 55', ''),
	('CRC (CrowdCoin)', '000007db550074c6535ce41c2a6043d0afbc86f17f1762b06e2cd65d100f7b5f', '1c 58', ''),
	('CRM (Cream)', '00000064f9440ba747396d1686dc56a2be9b215245c4ba7974913d65aa8f6dc1', '1c 05', ''),
	('CROP (Cropcoin)', '0000074d7678e79efb00bbdef7a4724403823110f28ef8263b879f39b8d372b7', '57 55', ''),
	('CRW (Crown)', '0000000085370d5e122f64f4ab19c68614ff3df78c8d13cb814fd7e69a1dc6da', '00 1c', ''),
	('CTO (Crypto)', '1471f84b77a71ff798a39012823edd7d91b11ad7f2b90263a6bbbbe12c4d03fb', '1c 05', ''),
	('CURE (Curecoin)', '00000ce427729d5393dbf9f464e7a1d2c039e393e881f93448516b1530b688fc', '19 1e', ''),
	('CYDER (Cyder)', '09cf0e681409d41bbc337834790ea4846c1872fb8ae05855b32c2ffb95ccbc2b', '14 8e', ''),
	('DEM (Deutsche eMark)', '00000ac7a13fffb72c10f6fd9a773dcf3e8388b8ffc359cee2483b1236ebcda1', '35 1e', ''),
	('DEV (DeviantCoin)', '00000e697a1e963f6ae8288419ffb0d59de9d232bac8efda8c6491d1c31e3139', '5a 0a', ''),
	('DGC (Digitalcoin)', '5e039e1ca1dbf128973bf6cff98169e40a1b194c3b91463ab74956f413b2f9c8', '1e 05', ''),
	('DIME (Dimecoin)', '00000d5a9113f87575c77eb5442845ff8a0014f6e79e2dd2317d88946ef910da', '0f 09', ''),
	('DLC (Dollarcoin)', '0000000013f91db600d56b852497767c013c2b5a4e62a182bd4a5ad6c93c732e', '1e 05', ''),
	('DMB (Digital Money Bits)', '3f4ce71618777f85a62fcba786e80273b1bc0224a851d59f3ff086200c61f145', '89 55', ''),
	('DMD (Diamond)', '0000029b550c0095513d9bb9dd14f88442573baca94d70e49018a510979c0f9b', '5a 08', ''),
	('DNR (Denarius)', '00000d5dbbda01621cfc16bbc1f9bf3264d641a5dbf0de89fd0182c2c4828fcd', '1e 5a', ''),
	('DOLLAR (Dollar Online)', '00000d69d6d9bb99b8d58438e238f58660c920b70b5e7f7ff9f68ea3835698fb', '1e 5a', ''),
	('DRXNE (DROXNE)', '00000c26d69561dab27af37a791a4e16e5f27012b8049f45d347ef090f52a2b8', '1f 14', ''),
	('ECN (E-coin)', '0000013ee9723e303e53c23690950cf8f35c43b69d75cac32c382ef47dbc6089', '5c 14', ''),
	('EGC (EverGreenCoin)', '00000a02cefbc063ba09034a6fbc123f7062b7ee0e4eed9128a1cadc7533e388', '21 55', ''),
	('EGG (EggCoin)', '00003d1bc115df47810ee300c9bf0b3943ee139d2863c384a3ac0d6dd07e3772', '21 55', ''),
	('EMB (EmberCoin)', '00000ff60784c4c8ceed0866d00de5742529ef3f1911e245f4126c5c293c88cd', '5c 6e', ''),
	('EMC2 (Einsteinium)', '4e56204bb7b8ac06f860ff1c845f03f984303b5b97eb7b42868f714611aed94b', '21 05', ''),
	('EMD (Emerald Crypto)', 'b297ecb2a87e6a306d0c2bbdbd0402cbb53368c74ac9ed2296c4a7815e599f1c', '22 05', ''),
	('ENRG (Energycoin)', '00000a5ac2dc57cfb0b92bc8be7731fe6a94a8c1c49a0d2f32e9e2da4f7d2308', '5c 08', ''),
	('ENT (Eternity)', '00000b602d00ef2d0466aa9156a905f59c6e5944a088782614a90e58089070c4', '21 08', ''),
	('EQT (EquiTrader)', '00000dddf1b7a90d3b3239094f8812699bdb348f873f0c29e68535717d5215b7', '21 14', ''),
	('ERA (ERA)', '00000040cc36d5f0dc9054d8b002f1bf1a1fbd1ca48065770d7db3d512422bd4', '1a 05', ''),
	('EVIL (Evil Coin)', '000008056bcc711afe7cdb1ff527cddfa981c7ef10883a9da0d5b1eb68a7a949', '4b 05', ''),
	('EXCL (ExclusiveCoin)', '000007156509515339b8d7ba056ca7c448a3c2be2eade1bc80440b3b4350bab5', '21 89', ''),
	('FAIR (FairCoin)', 'f1ae188b0c08e296e45980f9913f6ad2304ff02d5293538275bacdbcb05ef275', '5f 24', ''),
	('FGC (FantasyGold)', '000006b85859195cd62b57d137bba5871588d8f05cecc5fa21673e4c894e8997', '23 12', ''),
	('FJC (FujiCoin)', 'adb6d9cfd74075e7f91608add4bd2a2ea636f70856183086842667a1597714a0', '24 10', 'fc'),
	('FLO (FlorinCoin)', '09c7781c9df90708e278c35d38ea5c9041d7ecfcdd1c56ba67274b7cff3e1cea', '23 08', ''),
	('FLT (FlutterCoin)', '00000e95eda26ced69bcda5d4794e153c54b2a7edb7752439a7c5d376238c7e0', '23 14', ''),
	('FRC (Freicoin)', '000000005b1e3d23ecfd2dd4a6e1a35238aa0392c0a8528c40df52376d7efe2c', '00 05', ''),
	('FREE (FreeCoin)', '9ba33b76a1c80661bcc3a3ed1571d4fe54e448b42af5f2aa60c9db6b61c6e377', '23 39', ''),
	('FST (Fastcoin)', 'ecba185817b726ef62e53afb14241a8095bd9613d2d3df679911029b83c98e5b', '60 14', ''),
	('FTO (FuturoCoin)', '00000bb3fa6e7040e32c0f8e8218e928c37e177139b62ae1daba803e0543c175', '24 0d', ''),
	('FUNK (The Cypherfunks)', 'cc22a327027dda63764cb25db7ab2349ad67ecb5a6bae0e1b629c9defab3bb14', '1c 05', ''),
	('GAIN (UGAIN)', '0000000031bc418b96e5bd9a47b9b1f786a02234475cbb472d50855a93a421d1', '26 05', ''),
	('GAM (Gambit)', '00000bcebb12f0ec7bd562d5257215afb6641ce8b9712e3cc4bb91f0cb7aa0f5', '26 61', ''),
	('GAME (GameCredits)', '91ec5f25ee9a0ffa1af7d4da4db9a552228dd2dc77cdb15b738be4e1f55f30ee', '26 05', ''),
	('GB (GoldBlocks)', '000005fc99547a646f2273caa7a1f407ebd885ad89e0b019aa0a70c353598f38', '26 55', ''),
	('GBX (GoByte)', '0000033b01055cf8df90b01a14734cae92f7039b9b0e48887b4e33a469d7bc07', '26 0a', ''),
	('GEERT (GeertCoin)', '01e0ab8f22808260eae3e54c645d1dc137f3e06530b8232d4eee4eb6e4b02065', '26 05', ''),
	('GIN (GINcoin)', '00000cd6bde619b2c3b23ad2e384328a450a37fa28731debf748c3b17f91f97d', '26 0a', ''),
	('GLD (GoldCoin)', 'dced3542896ed537cb06f9cb064319adb0da615f64dd8c5e5bad974398f44b24', '20 05 32', ''),
	('GLT (GlobalToken)', '00000000fe3e3e93344a6b73888137397413eb11f601b4231b5196390d24d3b6', '26 05', 'gt'),
	('GPL (Gold Pressed Latinum)', '00000164dc3880ea186076b3f54652254df73f30aa94cab098dd50b1831766ef', '23 8c', ''),
	('GRC (GridCoin)', '000005a247b397eadfefa58e872bc967c2614797bdc8d4d0e6b09fea5c191599', '3e 55', ''),
	('GRIM (Grimcoin)', '00000733223215fa8ba50ae21c4b0142b773ceb8c9c912375156efd51dd09823', '26 55', ''),
	('GRLC (Garlicoin)', '2ada80bf415a89358d697569c96eb98cdbf4c3b8878ac5722c01284492e27228', '26 32', 'grlc'),
	('GRN (Granite)', '000009950383ab1f400a783688346f9fc6d21962944e0e40a17b35dc904bd82a', '26 05', ''),
	('GSR (GeyserCoin)', '00000f8c28f5ed6b3097af0be5d00f8cc240e5715322ee332d05722b539c3019', '26 3f', ''),
	('GTC (Global Tour Coin)', '7db09e449c2fcb04991f9fdcd13e59bbcdcfa56a84fc9353b1b555c1ff1688d3', '0b 05', ''),
	('HAL (Halcyon)', '0000044449d51b7f537583006cf141e2d5a55a28d0149d75bebaaad724a2b405', '28 1c', ''),
	('HALLO (Halloween Coin)', '00000bef71c5ffeb052afd75f793fa4eb6648db14c124db90390b8c36c20be28', '28 55', ''),
	('HBN (HoboNickels)', '000009ea5ef5019446b315e7e581fc2ea184315ed46c9ddeadc8aa9442deedc9', '22 08', ''),
	('HC (Harvest Masternode Coin)', '0000ebc8051bff80f7946f4420efb219e66f66b89fdc1df0ed8a30b428bf0033', '28 55', ''),
	('HOLD (Interstellar Holdings)', '000001c7205cc2fb5b0fc12de43b7e6d2526eb5a61b1731650cbb5a570b87243', '28 64', ''),
	('HPC (Happycoin)', '00000d32d307ff91c27e15562e11fa914f62de3f6aa7b8f5d3f63ba0f3340437', '29 14', ''),
	('HTML (HTMLCOIN)', '0000bf23c6424c270a24a17a3db723361c349e0f966d7b55a6bca4bfb2d951b0', '29 64', ''),
	('HVCO (High Voltage)', '000000e80102c0ce063a81d81683ae9ee15315e3237add9742dc14f84dcbd53a', '28 55', ''),
	('HWC (HollyWoodCoin)', '00000418c55096b5ffaad25266162c24c8c51241cbdc16b32d53311f65dbbc38', '28 55', ''),
	('HXX (Hexx)', '322bad477efb4b33fa4b1f0b2861eaf543c61068da9898a95062fdb02ada486f', '28 0a', ''),
	('HYP (HyperStake)', '000005fe04e512585c3611369c7ce23f130958038c18a462577d002680dab4fc', '75 08', ''),
	('HYPER (Hyper)', '0000067c1bf612492b2200b253d3a523efd323ee627bddcfcacbfd7d11ef8775', '64 65', ''),
	('I0C (I0Coin)', '00000000de13b7f748fb214e3f9c284fe6a57e1559fee545bfe473f72599c0d1', '69 05', ''),
	('IBANK (iBank)', '00000966ef8bbe4f8b00bd3267ab8a42c51f5ec45e04f892bf52b7a39b67ea90', '0a 55', ''),
	('ICON (Iconic)', '0000009e50ab7f225ea50a98da6969717e714a6ef6089fea3fae3c77b366365a', '66 55', ''),
	('IFC (Infinitecoin)', 'b10d5e83a5b2e62d9d872096bc20cae1a276ae6aacc02a71a5832b1fc9aeff85', '66 05', ''),
	('IFLT (InflationCoin)', '000001d598aef26e66fe34d3027ed1a88d49a01a5955d5b5c24088130cc8a993', '66 07', ''),
	('IMS (Independent Money System)', '0000048564bdab999e626d575bcb071a18f578fc6f3b640ee813f5735c7796c0', '03 55', ''),
	('IMX (Impact)', '0073cf5568e3ce7070f0094a9a02593296b7b54e70bdf5204871672a809a6759', '4c 8d', ''),
	('INFX (Influxcoin)', '00000cbd79dc030b9a4397f20a6607fcbd41a05a6ffdd6f8167c73c7123f18bb', '66 1c', ''),
	('INN (Innova)', '000003841e9ad6096539e5a6a0c3a0d3a3f71b96da0c1ecf744052e6ee3cc2cd', '66 14', ''),
	('IOC (I/O Coin)', '00000afad2d5833b50b59a9784fdc59869b688680e1670a52c52e3c2c04c1fe8', '67 55', ''),
	('ION (ION)', '0000004cf5ffbf2e31a9aa07c86298efb01a30b8911b80af7473d1114715084b', '67 58', ''),
	('IRL (IrishCoin)', '31afc6c26b37f0e474ee3456e15797c58035cf6519adc705b56ae89a406793b8', '21 05', ''),
	('ISL (IslaCoin)', '0000055bac210396d3152abfed2d8acf5d24da974d0349575330b8331a4b710f', '66 1c', ''),
	('ITI (iTicoin)', '00000a622d889580a343416e3bd9464ea0c38b6fad3ec7b71f144a1de6c5f22c', '41 14', ''),
	('JIYO (Jiyo)', '0000066e30a469e6a4a3fc73ffa500ba19d852e57e36e70dbb03d47fb865538d', '2b 0c', ''),
	('KEK (KekCoin)', '0000091bc0f9d1578c7979142b2ff70e6bf8ff7c388cf3dcb486cf19a7518949', '2d 58', ''),
	('KNC (KingN Coin)', '000004abf1a9742cec3abdb8e189a75b61c4b6ebd93c248876b838bd5d6d7eb4', '2d 55', ''),
	('KOBO (Kobocoin)', '00000c98be708f9ff86319738d4ce8778f1db7ce140d2d665cca9281eef433bd', '23 1c', ''),
	('KUSH (KushCoin)', '00000da47fa70170680a44fc227f643ff91cd9647c6b4c92a6150518b32bb17f', '2d 14', ''),
	('LANA (LanaCoin)', '0000095667f3c1fdbf0b9b4937be57c6401162fcfe72be373df27393f0c69d93', '30 05', ''),
	('LBC (LBRY Credits)', '9c89283ba0f3227f6c03b70216b9f665f0118d5e0fa729cedf4fb34d6a34f463', '55 7a', ''),
	('LBTC (LiteBitcoin)', '46f1eae198eddd22156b5cebf7023e3998981f518d558e42830edd2795b89b9f', '03 05', ''),
	('LCC (Litecoin Cash)', '12a765e31ffd4059bada1e25190f6e98c99d9714d334efa41a195a7e7e04bfe2', '1c 05', 'lcc'),
	('LCP (Litecoin Plus)', '000007ca97a92891d88e204cfe475193c9e68fa80d94b97796ba9bcd15e3301c', '4b 08', ''),
	('LEO (LEOcoin)', '00000b486d79051b82d3d843550fb893bf605005f098877c4a911f1f58dfd5ca', '12 58', ''),
	('LINDA (Linda)', '000000fa793257f502f94a3531aebdaf91b070324a8f5041324b80f4b0f74c51', '30 55', ''),
	('LIR (LetItRide)', '36e41150b60b2dd024c2649455870d9d955177d4ccaf5434efcc1404f1c8c3d0', '30 05', ''),
	('LOG (Woodcoin)', '30758383eae55ae5c7752b73388c1c85bdfbe930ad25ad877252841ed1e734a4', '49 05', ''),
	('LUX (LUXCoin)', '00000759bb3da130d7c9aedae170da8335f5a0d01a9007e4c8d3ccd08ace6a42', '30 3f', ''),
	('MAC (Machinecoin)', '6a1f879bcea5471cbfdee1fd0cb2ddcc4fed569a500e352d41de967703e83172', '32 05', 'mc'),
	('MAGN (Magnetcoin)', '000000f61edb1c1c06cb2177fa86ffa098051e625cdf7eb5203fae4e773559c5', '33 32', ''),
	('MAO (Mao Zedong)', '00000f83c8a7fb7ba26343cc23a0ae8a1f0cfb54e6cdf55050bd6a947e7aa456', '32 1c', ''),
	('MARX (MarxCoin)', '00000d2cc6b7f42962160af9436ff7852e9e4fdb7659624ef1df5d1ccacad43c', '33 05', ''),
	('MAY (Theresa May Coin)', '00000056b82939ea6dbaa22632c4ff5324f2b2c574286af11a380bdb40eda62d', '32 55', ''),
	('MAZA (MAZA)', '00000c7c73d8ce604178dae13f0fc6ec0be3275614366d44b1b4b5c6e238c60c', '32 09', ''),
	('MCRN (MACRON)', '0000008a544bd2fd7451b3eb9a88e7fbd1d765dcbcbe1cd1122fd0628ea35ed4', '0c 55', ''),
	('MEC (Megacoin)', '7520788e2d99eec7cf6cf7315577e1268e177fff94cb0a7caf6a458ceeea9ac2', '32 05', ''),
	('MEDIC (MedicCoin)', '0000ac3f71507372db48ac2626bed6c1321cade7292431b274647673ab60a7ee', '32 55', ''),
	('MEME (Memetic / PepeCoin)', '00008cae6a01358d774087e2daf3b2108252b0b5a440195ffec4fd38f9892272', '37 55', ''),
	('METAL (MetalCoin)', '0000069a10d81a433e391e3f6696eaaf892c1711388dac257209cca300577e65', '32 1c', ''),
	('MINT (Mintcoin)', 'af4ac34e7ef10a08fe2ba692eb9a9c08cf7e89fcf352f9ea6f0fd73ba3e5d03c', '33 08', ''),
	('MLM (MktCoin)', 'dcbcae705b0af93fe0aaad1cc588ba243d02ed543d09bf5b167127c05cfcd5ce', '6e 73', ''),
	('MNM (Mineum)', '000003572d81eb2b1bbae0720300714f9791f440988d3c04e46fe255de8e281d', '33 55', ''),
	('MNX (MinexCoin)', '490a36d9451a55ed197e34aca7414b35d775baa4a8e896f1c577f65ce2d214cb', '4b 05', ''),
	('MOJO (MojoCoin)', '00000b38581f2f7297c2be4689e26dca446cb8c86d23e034791e0833dcea0b8c', '32 1c', ''),
	('MONK (Monkey Project)', '000009e335cea03f1432c49c44893095f18e261c4d78de38882961f92f4b22c7', '33 1c', ''),
	('MOON (Mooncoin)', 'bd687cbbac4842724d4b1dfd2e1a6ce35d765db05635b3ebd3810ba66ac5aee9', '03 16', ''),
	('MRQ (MIRQ)', '000000c3bb8288f6627ffcb2cd8444bb37ab2cb63146ce4abef121b842514bd6', '6e 28', ''),
	('MST (MustangCoin)', '000007a1a66bbb8c2147bd2d06bca3463d588655c326051b63f12d6130844f5f', '30 1c', ''),
	('MTNC (Masternodecoin)', '00000016046213f1d00cf060b74be707ee78cf9fadb6e5717935295c1ca3d9a4', '32 05', ''),
	('MUE (MonetaryUnit)', '000002acd994a815401fbaae0e52404b32857efd0b7b0c77b8e0715ccdd6d437', '10 4c', ''),
	('MXT (MarteXcoin)', '617fc383b07fbab3505213b41fe34f9705b92d854a9f72593cb616e4726e155c', '32 05', ''),
	('NEVA (NevaCoin)', '0000067865dd821b9f8b2dcdfb367c9d1344d3335fa6fc6d7940b026b88169a6', '35 05', ''),
	('NLC2 (NoLimitCoin)', '000000c97e5317f440753bb4b0155badbce95fa893cb65d677385df2f07f7a2e', '35 55', ''),
	('NLG (Gulden)', '6c5d71a461b5bff6742bb62e5be53978b8dec5103ce52d1aaab8c6a251582f92', '26 62', ''),
	('NLX (Nullex)', '00000e1a057a1f4ede09d189c448ec56b260eb2a6c4744d46352f97ad8be838e', '26 55', ''),
	('NMS (Numus)', '0711d3aa8846a5a90ab56f0653e066351080f095661c573a45cb94737a82c37c', '15 14', ''),
	('NUMUS (NumusCash)', '00000e2bbd11364371c9c5b22d84fa7f6e6807dd86c52356daba0c1fcde76567', '35 55', ''),
	('NYC (NewYorkCoin)', '5597f25c062a3038c7fd815fe46c67dedfcb3c839fbc8e01ed4044540d08fe48', '3c 16', ''),
	('OCC (Octoin Coin)', '000059ccb73d95cf54b1ab4f23a1d1821f7ebf3246b9f125562bb78ddc254323', '73 53', ''),
	('ODN (Obsidian)', '0000006dd8a92f58e952fa61c9402b74a381a69d1930fb5cc12c73273fab5f0a', '4b 7d', ''),
	('OK (OKCash)', '0000046309984501e5e724498cddb4aff41a126927355f64b44f1b8bba4f447e', '37 1c', ''),
	('OMC (Omicron)', '000003f746e0a666c19ab4eecd597b492ade4d0c3e4d550014372f2f2e2eade2', '0f 55', ''),
	('OPC (OP Coin)', '000093fe59ae8a91008a91b1c10f2ca313bcc9656776c79d84bb4c9ccc26cf80', '1c 55', ''),
	('ORE (Galactrum)', '0000082da923a04678394f873852c7f08b777af30224b6e23296f586370e80ae', '26 10', ''),
	('PAK (Pakcoin)', '3091f440b6dfcf5d00be71b75bceded11f8606decaa339fe2c9f59e8efcfded2', '37 05', ''),
	('PART (Particl)', '0000ee0784c195317ac95623e22fddb8c7b8825dc3998e0bb924d66866eccf4c', '38 3c', 'pw'),
	('PHR (Phore)', '2b1a0f66712aad59ad283662d5b919415a25921ce89511d73019107e380485bf', '37 0d', 'ph'),
	('PHS (Philosopher Stones)', '3c2ba73eae76c802be5e7e2da8316268b63b0335365eaa8dff76cc1d76662533', '15 08', ''),
	('PIGGY (Piggycoin)', '00000561d6f5f76b0c101ba6bac27ad99a18fc8927c6af844adfd913097e9271', '76 1c', ''),
	('PINK (PinkCoin)', '00000f79b700e6444665c4d090c9b8833664c4e2597c7087a6ba6391b956cc89', '03 1c', ''),
	('PLACO (PlayerCoin)', '00000f2c9cbab0cf50346d1dd4d55e44afe6430fcaea9eef6f26b1868acb2f9f', '37 55', ''),
	('PND (Pandacoin)', '68fad98bd07315eef904fa3bf4344a38cb4f05549f659272bad7b4e88961d4c5', '37 16', ''),
	('PNX (Phantomx)', '6e63025da5bd0721303f35e62ec8452a3e684cfd99598ecea14ca198e97dc2c8', '37 05', ''),
	('POLIS (Polis)', '000009701eb781a8113b1af1d814e2f060f6408a2c990db291bc5108a1345c1e', '37 38', ''),
	('POP (PopularCoin)', '00000e1438374d15f55c670fcae8d7cce5456a0b4cfa7429503eaeb46f6d55d4', '38 05', ''),
	('POST (PostCoin)', '000005c17d0f7e6ff81c28d4ef2dd07be2e9363582efbdc7481bad70636be4ec', '37 1c', ''),
	('POT (PotCoin)', 'de36b0cb2a9c7d1d7ac0174d0a89918f874fabcf5f9741dd52cd6d04ee1335ec', '37 05', ''),
	('PROUD (PROUD Money)', '00000dd205a31c99554c350b8f2d469369e873e04949dff83094f79e35aa9e3e', '61 26', ''),
	('PURA (Pura)', '0000059f97335f77b9fd3c1a22f584fb01ea94e22fed7c02f3e54c0049faadd8', '37 10', ''),
	('PURE (Pure)', '0000555c3b7b3f248dc11f0611cb0bbfb0377f4c4406101c10f416dd4f4eaa76', '37 55', ''),
	('PUT (PutinCoin)', '000002533dfcd597bfb748a6e87f2e6a0b3e50b662e2301e9d338f5d24520829', '37 14', ''),
	('Q2C (QubitCoin)', '0000049ce6324e2f3f17eec90ce7e1f0bc9bcb44f85d769621d83cbb223ddc03', '26 09', ''),
	('QBC (Quebecoin)', '00000948015ca05a2197f8f676476c9dbc11de07c87e1a46f2331ea10f33087d', '3a 05', ''),
	('QTL (Quatloo)', 'bcb2bb00da6bdf5f80e2afce42307b7fe664f3ec789b6c61936e03ea0e9cf5cc', '3a 05', ''),
	('RADS (Radium)', '000000770c6aea829bb1ace7b06497f71799a6358e0e292740c4f9443a17bfb6', '4c 3a', ''),
	('RBY (Rubycoin)', '00000760e24f1ad47f7a6e912bc9ed2b9ce013fc85ba217da8b079762f6b0058', '3c 55', ''),
	('RC (RussiaCoin)', 'fec5da8a697f919cf2c6583adbf41887ea95f7fc1bcb6bb0016b035e0a355dce', '3c 4b', ''),
	('REGA (Regacoin)', '52dc4c1688b419e13c68d355a02088b254b5b8e0d7446867f2c0c652137709e6', '3d 05', ''),
	('RIC (Riecoin)', 'e1ea18d0676ef9899fbc78ef428d1d26a2416d0f0441d46668d33bcb41275740', '3c 05', ''),
	('RNS (Renos)', '00000e590857f6bf83e3ae07b56528e47565115465f9d4e8ead2c5bffb1a9edc', '3c 1c', ''),
	('ROOFS (Roofs)', '000002026c1880506adfbaf9c9aa468764eb7bd4757446b5a8bc409af0f9339a', '3c 55', ''),
	('RPC (RonPaulCoin)', '12e05e8d4a8258aed79e113ee429c5194ee1c8999f50df176ecea97380d474ab', '3c 03', ''),
	('RUP (Rupee)', 'fb6a19a31293de12035e5cdaadce2a8552d3feeec6fa5f910101d9d8c579b566', '3c 05', ''),
	('RUPX (Rupaya)', '0000059f8ba2b9ec3f6690af8d118ff1ffd7d791a420636d147846393d7be6b2', '0f 08', ''),
	('SAGA (SagaCoin)', 'e523a92cbe17c3e13fbc1bf191e79138c9dfbe61199ede7870b4d5abd89c0e93', '7d 2c', ''),
	('SAK (Sharkcoin)', '000000042864103f8cd5cb2c644e71bdc109e80249fae4ec5d0e384c884ff2dd', '3f 09', ''),
	('SBC (StrikeBitClub)', '00000a082edd9c65494b1f206f81dc9f4781556d5e4013aa5566ce0f0cb9a579', '0d 55', ''),
	('SEQ (Sequence)', '000000251356c62e0aa14c63e2b0db2a05ac0d3316ea5000c797a281be8c9fd7', '3f 40', ''),
	('SIB (SIBCoin)', '00000c492bf73490420868bc577680bfc4c60116e7e85343bc624787c21efa4c', '3f 28', ''),
	('SKC (Skeincoin)', '0000046cebed69de151ada93a60cb8a5f9490a196399abe714bb83ad5b20f985', '3f 0c', ''),
	('SLR (SolarCoin)', 'edcf32dbfd327fe7f546d3a175d91b05e955ec1224e087961acc9a2aa8f592ee', '12 05', ''),
	('SLS (SaluS)', '000003f07d368792f736f3098ad7201bb821883fbb66b27a8ee65be273847e02', '3f 17', ''),
	('SMART (SmartCash)', '000007acc6970b812948d14ea5a0a13db0fdd07d5047c7e69101fa8b361e05a4', '3f 12', ''),
	('SOCC (SocialCoin)', '716b50a3d5c5e9c5cd4fdbdf68c618712e3595cc324053ffd617082103cf5e6b', '3f 05', ''),
	('SONG (SongCoin)', 'c2e1053b8b32c0aba8039421206c6760558d4fcd264394834fcf00a3245eca91', '3f 05', ''),
	('SPACE (SpaceCoin)', '00000beb628cb003ee6fa0145731dff34960e01cd9ce877b23ce1395dfb93088', '3f 34', ''),
	('SPD (Stipend)', '7a5541643f97ca4bff6cd7b01e3fbea04002760713320a5750276d9b9c71d845', '3f 15', ''),
	('SPHR (Sphere)', '00001f60dc7ff24d6eefb369ce6878e886815907cf44ceb45aa12a1d30b28acd', '19 55', ''),
	('SPK (Sparks)', '00000a5c6ddfaac5097218560d5b92d416931cfeba1abf10c81d1d6a232fc8ea', '26 0a', ''),
	('STAK (STRAKS)', '00000df14d859c4b3219d93978bcf02afc123d2344a2ed39033e1208948aa7c0', '3f 05', ''),
	('STN (Steneum Coin)', '6786546873c422dfc3780ea05ebce6b6ef8056ec77541c66f6336d7d64cf69bf', '3f 05', ''),
	('STRAT (Stratis)', '0000066e91e46e5a264d42c89e1204963b2ee6be230b443e9159020539d972af', '3f 7d', ''),
	('STV (Sativacoin)', '000006f40075bafa504d64ac179d47dc09faae31f35209431a5d2398f88de3e2', '3f 1c', ''),
	('SUPER (SuperCoin)', '00000130028bd75067e05b06fe8126e7f8ce8027a67898a6d649d0e239232a75', '3f 1c', ''),
	('SWING (Swing)', '000000c856fd696b02fe03df844aa7b1b92480a959d5595a5c942f129fae2220', '3f 55', ''),
	('SXC (Sexcoin)', 'f42b9553085a1af63d659d3907a42c3a0052bbfa2693d3acf990af85755f2279', '3e 05', ''),
	('SYS (Syscoin)', '000006e5c08d6d2414435b294210266753b05a75f90e926dd5e6082306812622', '3f 05', ''),
	('TAJ (TajCoin)', '00000b414afcc2b242531999ae4cc5e7279eaa1508aa72cb289cc175ebb1db2b', '41 05', ''),
	('TELL (Tellurion)', '000003034531d80c294d555923c0be7577aafbae370e2a3ca787fa0e509000c7', '41 32', ''),
	('THC (HempCoin)', '00000dd93ea1774f94a1ac8d26fa5bc165c1bc3d415b9c37ecb8a6ebe5e05fb1', '28 08', ''),
	('TOA (ToaCoin)', '000006cb2d081254e84a103ab457c64f8d8bf01c52fa00e5a3cefc5986bb167b', '41 17', ''),
	('TOKC (TOKYO)', '00000d49a58b1928c5c66347a4d869b97ec8288a54ea0b846e8bfd1a4d5369c7', '41 55', ''),
	('TOP (TopCoin)', '00000d439165d4f937bd617eb8ee539ce9e801d8874ecbe90b2a54978a88d340', '7f 08', ''),
	('TPAY (TokenPay)', '000008b71ab32e585a23f0de642dc113740144e94c0ece047751e9781f953ae9', '41 7e', ''),
	('TRK (Truckcoin)', '000005fe04e512585c3611369c7ce23f130958038c18a462577d002680dab4fc', '75 08', ''),
	('TX (TransferCoin)', '9672529bc958a440a8acd061d914120d44c914a06454b82d3e1cd68fe4f1f916', '42 55', ''),
	('UIS (Unitus)', 'd8a2b2439d013a59f3bfc626a33487a3d7d27e42a3c9e0b81af814cd8e592f31', '44 0a', ''),
	('ULA (Ulatech)', '1b12b0f061a5e8313157563b86bef7d73b45dc6668a084b9b4c1615c9c9d9a34', '44 05', ''),
	('UNIFY (Unify)', '943dc625657143761f0f01dbf08c45a02260fc4089a27b20de3e42ae8a49154f', '44 05', ''),
	('UNIT (Universal Currency)', '00000007f1fac8c118dcfd23e8a75303112ba9a05add3b092daee24137a3aede', '37 55', ''),
	('UNO (Unobtanium)', '000004c2fc5fffb810dccc197d603690099a68305232e552d96ccbe8e2c52b75', '82 1e', ''),
	('USC (Ultimate Secure Cash)', '00000438d60fb1a01a92a141f86d367589fd6190727d246ad24ac4119d3e6691', '44 7d', ''),
	('VEC2 (VectorAI)', '00000d5fdbc741683f8ca202c7827a3904a417d8fa68b3f1db5d3d4f3f6df3d6', '46 2d', ''),
	('VIDZ (PureVidz)', 'd4593568eaa0db15bf551bbe322d9782cc2aaf709f3d7b5696c172b9c89fa68a', '47 4b', ''),
	('VIPS (Vipstar Coin)', '0000d068e1d30f79fb64446137106be9c6ee69a6a722295c131506b1ee09b77c', '46 32', ''),
	('VISIO (Visio)', '100944391b1edc3090600c5748a9373665500e80dc2a2e4b74e2168c3252ee47', '47 7d', ''),
	('VIVO (VIVO)', '00000f6be3e151f9082a2b82c2916192a791090015b80979934a45d625460d62', '46 0a', ''),
	('VOLT (Bitvolt)', '0000038be9d28a7189fdfbd10e2c05fa51e555430da4967b03dcd374ee1ba9ec', '46 55', ''),
	('VRC (VeriCoin)', '000004da58a02be894a6c916d349fe23cc29e21972cafb86b5d3f07c4b8e6bb8', '46 84', ''),
	('VSX (Vsync)', '00000a47e5f67b18cc1bd58c9e50b5295370cc36df1245a2cd07bf6bb2486e72', '46 0d', ''),
	('VTA (Virtacoin)', '5f33a78519f106f8a557e2ebf241e5d48399b6e1ee30430ea8027be9cbd5a376', '00 05', ''),
	('VULC (Vulcano)', '00000c97024259dbf60183b2f690eb2620b910f99f06f60fd4f257aaffe22792', '46 55', ''),
	('WC (WINCOIN)', '00002d070395eb2af340fd091ffc40cfb81b2a37d467bbb34a80be86d2bc1048', '49 53', ''),
	('WINK (Wink)', '0c03588e4356376c863ec4457a6fa15f99b952664e465af534dcd6a73e931ff1', '30 8e', ''),
	('WOMEN (WomenCoin)', '00000ef1a0dccdb746baf4e0d2b13418146d3a061794a2683ef47198b18273ef', '49 55', ''),
	('XBTC21 (Bitcoin 21)', '00000c47a139316db36ffe3dd5f33c804de041ad813a818a8bd33bbb2d601bbc', '03 14', ''),
	('XBTS (Beatcoin)', '000007e05a3d44899ed55900b6feebd5c2d6a19086c133a53d85130756786855', '19 1c', ''),
	('XCO (X-Coin)', '00000f209aae935f038ccbbbf91dee178d495863ef623caeb8c05d98ea0c5278', '4b 55', ''),
	('XCT (C-Bit)', '00000000093e0ed39feedbc6d2f109303db2f5b993c8c8c853081e05ac840305', '00 05', ''),
	('XGOX (XGOX)', '000008eef0757069abb9455e104b18411a49bc2d6c351f0a7371e4599def8bc2', '26 55', ''),
	('XJO (Joulecoin)', '0000077e5cce889f0920029bf89e8ecb16f7be38e1019c3e21c26d4687ce11f5', '2b 0b', ''),
	('XLR (Solaris)', '00000c393bf1eaf9757be560092cc08a7b1ff0345e874b12521522e27862d7d7', '3f 0d', ''),
	('XMY (Myriad)', '00000ffde4c020b5938441a0ea3d314bf619eff0b38f32f78f7583cffa1ea485', '32 09', ''),
	('XP (Experience Points)', '0000065a10945931644cdda436d5ad0742d085e9dee3e7fdd51b822626727e78', '4b 14', ''),
	('XPTX (PlatinumBAR)', '000004de475b31954fbf3febb2c9d88da9a5591323cec370dfdb8a8b0ce3f2d8', '37 75', ''),
	('XQN (Quotient)', '000035ed4831dc8024bd05ca9c7d94647f2ec655022cfe16d25811cbd2ed4a81', '3a 7d', ''),
	('XRA (Ratecoin)', '0000093f866ed96661b2b4893f1c9e4f163698acbebfb8754da507c7f07090e9', '3c 1c', ''),
	('XRE (RevolverCoin)', '0000004638488c509bcac3bbef81e601c96783f208cb7ca75b54fea5acbaad46', '00 05', ''),
	('XSN (Stakenet)', '00000c822abdbb23e28f79a49d29b41429737c6c7e15df40d1b1f1b35907ae34', '4c 10', 'xc'),
	('XSPEC (Spectrecoin)', '000001fd6111f0d71d90b7d8c827c6028dbc867f6c527d90794a0d22f68fecd4', '3f 88', ''),
	('XTO (Tao)', '0000c1c4b036f822bd91dc2006b5575b9c3617903925b8e738803e094cd23f20', '42 03', ''),
	('XWC (WhiteCoin)', '000007d69ba0f79b4823effb06b08663e2e4c51ed03aaeb547e2e0b83fd37b73', '49 57', ''),
	('YTN (YENTEN)', '00001828d845205a951f9609e011775e035b00c7fb476310261ef30460cdccab', '4e 0a', ''),
	('ZEIT (Zeitcoin)', 'dea6b9e435686c66f5178eb9f04e18b4fc040a639ccd5cd90f31e5343afb5b36', '33 08', ''),
	('ZENI (Zennies)', '901c06ab0885ac4445629e2a52edfafb036c311661416402079c5036cf32ea33', '50 48', ''),
	('ZET (Zetacoin)', '000006cab7aa2be2da91015902aa4458dd5fbb8778d175c36d429dc986f2bff4', '50 09', ''),
	('ZOI (Zoin)', '23911212a525e3d149fcad6c559c8b17f1e8326a272a75ff9bb315c8d96433ef', '50 07', ''),
	('ZYD (Zayedcoin)', '00000c4d2b780b14852b4c6f112b9267f204578ae68de2e612e27b601e204074', '51 05', ''),
	('ZZC (ZoZoCoin)', '00000559942ead693874f5b639d7152fde8c40015ea0885add2814d167eb504c', '4c 10', ''),
	('BLK testnet', '0000724595fb3b9609d441cbfb9577615c292abf07d996d3edabc48de843642d', '6f c4', ''),
	('NVC testnet', '0000c763e402f2436da9ed36c7286f62c3f6e5dbafce9ff289bd43d7459327eb', '6f c4', ''),
	('ZCL testnet', '03e1c4bb705c871bf9bfda3e74b7f8f86bff267993c215a89d5795e3708e5e1f', '1d25 1cba', ''),
	('$PAC testnet', '00000da63bd9478b655ef6bf1bf76cd9af05202ab68643f9091e049b2b5280ed', '78 0e', ''),
	('42 testnet', '00000bc79a2049b1430c77d81fad3373070e65668b21792d298ae5dde3e7abb8', '6f c4', ''),
	('ABJC testnet', '446de92737e111de39af38837ba50dc1adb60c208bf09d4c26ac9549eb0f6021', '6f c4', ''),
	('ACC testnet', '93c2ed969aedded98026e9ee8f2c0c6213329d1f4e3b0df19a53d01378e40cd4', '6f c4', ''),
	('ADZ testnet', '000008da0e16960d6c2548da4831323b956d61370e2a3fdc5150188c5c478c49', '6f c4', ''),
	('ALQO testnet', '0000083eda581357fce6db177da9049ee583b3d32236d4ff52e1f86fee2d5aad', '53 12', ''),
	('ANI testnet', '0000042d48638031294f0d84a027e895c1a321612dc326e6adc7a6c07deb352c', '77 c7', ''),
	('APR testnet', '00000a8cc5b18e27b3b0068d3a554d4f9b5661b092f4d467a8df2ca9407fef27', '62 0c', ''),
	('ARC testnet', '000007ddc82c93642da51870d1d549c6b91c44d290aad2b9d95e90f17ec2fc2b', '53 09', ''),
	('ARCO testnet', '00005b3bb1da9b87ce69834b3b1bd98018eccf663c3a4e3c89827a4c0c3b2933', '00', ''),
	('ARG testnet', '6bee778b0f99ee7a02635bc7de7d2c28f8a844f8c3aa01cb19b02adb9a169461', '58 bc', ''),
	('BENJI testnet', '30be3f60eda0d41cae6cb172b584ec9d524156890bf5909e394679b651593ae2', 'fe fc', ''),
	('BERN testnet', '787cd5c72fe58e6eb86845ca45eee05c932310ed684a6a712382a4a1de031f89', '56 c4', ''),
	('BITOK testnet', '0000df5f98453dbb5161d724fd4eb8a00b54d4a0e6ecad965abf0b2818ba8032', '7f c4', ''),
	('BLAZR testnet', '7b026df6f36ca2f3516c1026ae4615907767d780ad4277074543a74e3fdf921e', '7e 7c', ''),
	('BLOCK testnet', '00000f90ac260859e4515356719d94c9fb8cadb1a3dda186a64ac41ce4c3c7a7', '8b 13', ''),
	('BLU testnet', 'b8d9c75508ad7d021f83a08852d0537110ad233ec4088e2856fdb6e6a7a00549', '24 26', ''),
	('BOLI testnet', '000008da0e16960d6c2548da4831323b956d61370e2a3fdc5150188c5c478c49', '6f c4', ''),
	('BSC testnet', '00000344d8f4c75001f0fda455567ec2dd0b7ee1d19cf45d6e3fa15472055b1c', '7f c4', ''),
	('BSD testnet', '43f9bd8f69fabb104a127606edc72c9a144da46d27ddb0817fb3462021d9e367', '6f c4', ''),
	('BSR testnet', '00000b5911130805e916ccfdbd3d8975381ca7561424d3a453d7f38aa64adae5', '6f c4', ''),
	('BTA testnet', '00000a6800e5e2b43515cd12da56861eb482ebcdfa6ee92c1a8d7836ff654500', '6f c4', ''),
	('BTCD testnet', '0000a3af4d553378169e82ac59a767b343ad5a4b8acb9c84ca4d3fbd0ae54fee', '6f c4', ''),
	('BTCP testnet', '03e1c4bb705c871bf9bfda3e74b7f8f86bff267993c215a89d5795e3708e5e1f', '1957 19e0', ''),
	('BTCR testnet', '0000bc53a50f95a98dd38be1ea73577e73f6232ad6483c213575a589ae32f8a0', '6f c4', ''),
	('BTG testnet', '00000000e0781ebe24b91eedc293adfea2f557b53ec379e78959de3853e6f9f6', '6f c4', ''),
	('BTGEM testnet', '000003d7b81b08a6fd709d76e9d235605a811b71bef07950a307370a191d419b', '6f c4', ''),
	('BTX testnet', '02c5d66e8edb49984eb743c798bca069466ce457b7febfa3c3a01b33353b7bc6', '6f c4', 'tbtx'),
	('BUB testnet', '0000772c897ca2f18846c85ccba7be651cdc5c30c7dfe437a5e1c76dda262e88', '6f c4', ''),
	('BUZZ testnet', '00000a336bf3e2be21c2ce9a3f9bc9849c697475d0de85e201bdc3452f3c343b', '7f c4', ''),
	('BWK testnet', '000001a2f1a9a313468d66b81dd2cb199f6f8f5d426198a7c4daa9c3f9498285', '41 0c', ''),
	('CARBON testnet', '027c03874be8e8c1ead6518fd37f5c416e0eb02d5982919a21a2a7f8b86c80c8', '71 c4', ''),
	('CAT testnet', 'ec7987a2ab5225246c5cf9b8d93b4b75bcef383a4a65d5a265bc09ed54006188', '17 53', ''),
	('CHAN testnet', 'fd7e409a273c81abdcb5249eb42c590d2d2f0618f24fef2b56e2570734459cca', '6f c4', ''),
	('CLAM testnet', '00001924120e93f445dd4adb9d90e0020350b8c6c2b08e1a4950372a37f8bcc8', '6f c4', ''),
	('CLUB testnet', '0000fb7faf0608bb189df6bfde6c17b7d9bb337056bb8c97f7973f929b493a4e', '6f c4', ''),
	('CMPCO testnet', 'b78197f0e175697646db1f738edc1ffdcb30588ebe70e7e16026489076577061', '6f c4', ''),
	('COLX testnet', '6cd37a546cfaafeee652fd0f3a85ba64c0f539f771a27fca9610cdc2f3278932', '8b 13', ''),
	('CRC testnet', '00000a8d0db898c786060f839e63529700bd00e4708b028206a8a60f391566d8', '1c 58', ''),
	('CURE testnet', '0000a25934ca63ddc77adf8fe033cfb5f847e5687943ad717bb95ff041a74eb7', '6f c4', ''),
	('DEM testnet', '0000fa2783bec51b4039b29d61bd2bff61be74cdd4404f582b5b3f8fd3d15921', '6f c4', ''),
	('DGB testnet', '308ea0711d5763be2995670dd9ca9872753561285a84da1d58be58acaa822252', '7e 8c', 'dgbt'),
	('DGC testnet', '9dc0f1255caf75497a73dd0183d06b45dbe23bdfc90f67a2fb124a19be1a4cde', '1e 05', ''),
	('DIME testnet', 'e5524c7f4b08e6a04689a551fa060d9e39934991d5a4111105d9359447733285', '77 c7', ''),
	('DNR testnet', '000086bfe8264d241f7f8e5393f747784b8ca2aa98bdd066278d590462a4fdb4', '12 74', ''),
	('DRXNE testnet', '0000c763e402f2436da9ed36c7286f62c3f6e5dbafce9ff289bd43d7459327eb', '6f c4', ''),
	('ECN testnet', '0000c763e402f2436da9ed36c7286f62c3f6e5dbafce9ff289bd43d7459327eb', '6f c4', ''),
	('EGC testnet', '00002423cec5e6f756042ad0d08c416075de6aa5e92c883ee12504c24e83bb7d', '5d c4', ''),
	('EMB testnet', '000067596509a7006e9d4d0978441e23ff5e18903b127a4a975833fff92b7b99', '5d 6f', ''),
	('EMC testnet', '0000000810da236a5c9239aa1c49ab971de289dbd41d08c4120fc9c8920d2212', '6f c4', ''),
	('EMC2 testnet', 'a4271888b5e60092c3e7183a76d454741e9a7a55f2b4afbe574615829e406bee', '6f c4', ''),
	('EMD testnet', '893f3509f074447e18e387f173a9d1773df4089a6121023a669c499b588869c9', '6f c4', ''),
	('ENT testnet', '000004be80c8a589024cb741114475d7d83ab0473c85d6131443f67f8d6f3f30', '5d 0a', ''),
	('EQT testnet', '0000022908b074b5f1d1164772d32b9385e285ad9ad5c84009973b442038fa82', '6f c4', ''),
	('FAIR testnet', '5df7281a262d9a6251e65d12bdb78c6a69041c7d28e209df2a7719059de3088c', '6f c4', ''),
	('FGC testnet', '000005b218ee50a90d18144376a07d8fa5e2477b234c1a7df54fa29229ecf96c', '41 0c', ''),
	('FJC testnet', '96bd214d68bcbfe9c786c4da26cf71fb6bbb6f24032065bdf2f4cd2b003d9c72', '4a c4', 'tf'),
	('FLO testnet', '9b7bc86236c34b5e3a39367c036b7fe8807a966c22a7a1f0da2a198a27e03731', '73 c6', ''),
	('FLT testnet', '000074e6ba00a73a1ab0a802b1665107690a23d2b1b2363a83f102aaa78a8708', '6f c4', ''),
	('FRC testnet', '00000000a52504ffe3420a43bd385ef24f81838921a903460b235d95f37cd65e', '6f c4', ''),
	('FST testnet', 'f5ae71e26c74beacc88382716aced69cddf3dffff24f384e1808905e0188f68f', '6f c4', ''),
	('FTC testnet', '7734b3734ab1f0d0758e6c274622a377092549df05f6a4fe6939cbc754939169', '6f c4', 'tf'),
	('FUNK testnet', '8da4b127dd8a5317d2165690c97ecb5947839e7cf106c1e762728e5b24cfcde4', '6f c4', ''),
	('GAM testnet', '00000a6b3167cd44779db506b85e84144b6ac0a5c2b1f2ce3e5ebb0ba9306fec', '64 80', ''),
	('GAME testnet', '153b15fb136894fc92041175a59038d4b155b22d40d2885a7996f170d95c1d20', '6f c4', ''),
	('GBX testnet', '00000c958ba1a0fe2174effe57a7f39c4c32b8341f1efa20be78b48b6b6bb353', '70 14', ''),
	('GIN testnet', '00000ac0100fe889e7130e47d13819cc91eba5646dc1e8fc050c7a67532565ed', '8c 13', ''),
	('GLD testnet', '63ee26429068a53a39ab251fb3d611bbac9539651f1bae5d7e73adac3767e513', '6f c4 3a', ''),
	('GRC testnet', '00006e037d7b84104208ecf2a8638d23149d712ea810da604ee2f2cb39bae713', '6f c4', ''),
	('GRLC testnet', 'b25004ec2dc27689999f9ee14856ee0464d7f73f3fae3cf43c1d40f89c141aea', '6f 3a', 'tgrlc'),
	('GRN testnet', '0000048163d0f3a7c442828a87228277fb102e059e14ea22b3968e145ead7480', '6f c4', ''),
	('GSR testnet', '00002a22a9993977bc613c110e298131d808ae2923e42714547841e5b8bd436b', '6f c4', ''),
	('GTC testnet', 'b78197f0e175697646db1f738edc1ffdcb30588ebe70e7e16026489076577061', '6f c4', ''),
	('HAL testnet', '9a9e20c1cc8dc1297fc4842e1b358a576db6c985f6dc4a6b8cf16f36f69aa54d', '6f c4', ''),
	('HBN testnet', '0000f9e0292f278190e4d58cd1e1e9a32b7466c8092bd2371ffc80b06f8eca4a', '6f c4', ''),
	('HOLD testnet', '00008783573601e55e38841fb2bcaf3bf52c323bc36190d19ce2ccb42b2c106c', '28 64', ''),
	('HPC testnet', '0000c763e402f2436da9ed36c7286f62c3f6e5dbafce9ff289bd43d7459327eb', '6f c4', ''),
	('HTML testnet', '000013694772f8aeb88efeb2829fe5d71fbca3e23d5043baa770726f204f528c', '64 6e', ''),
	('HVCO testnet', '0000d78f6443e99c5cb56a0ef110f8cf0b28da89b3cc3ee0cbacfb10d6196872', '6f c4', ''),
	('HYP testnet', '534d8009c099b04d05d7475f48eea977ca2fedaf409e233c884eff34d2efdb8e', '6d c4', ''),
	('HYPER testnet', '0000024551a7ceb01f17bcfee40f05e18b8f83c0fd49f2fbafc9bf95b77614f2', '6f c4', ''),
	('ICON testnet', '00009ae2655bef17fbf0fcfe87dc8702c5ac139bfbd83d24ef749efaa07a4e09', '6f c4', ''),
	('IFC testnet', '47cfc1ea5d27a873dcc90fa8befc9378dbc793ca68dd608d4f6aa123437701ba', '6f c4', ''),
	('IMS testnet', '0000724595fb3b9609d441cbfb9577615c292abf07d996d3edabc48de843642d', '6f c4', ''),
	('INFX testnet', '0000a3702fcced20983244e54290842fc199faf457863913ef7e631b6732a8d3', '6f c4', ''),
	('INN testnet', '0000042893def7fbac13873db544dc5924fb083f17701255fcf85ec03936f388', '70 0a', ''),
	('IOC testnet', '5f97300cd3dc3d2215dd38ce6d99bf7d5984bb62b2777060d3b5564298bd5484', '6f c4', ''),
	('ION testnet', '0000002bed128b6b2a62bd8edd4e6f8a414eac38e256aa0194adb8c93fe18132', '61 c4', ''),
	('IRL testnet', 'f5ae71e26c74beacc88382716aced69cddf3dffff24f384e1808905e0188f68f', '6f c4', ''),
	('ITI testnet', '00006d231ae9d3a12200a0cee284140dcf2151e5c171600f04c6762730bd963e', '7f c4', ''),
	('KEK testnet', '0000c7b67a057053c5043fad3ae7896f3d3172361ba4a850abb24f6dd80df5dc', '6f c4', ''),
	('KOBO testnet', '0000d20b7549d1457039ebc7d0c8ea5f6d6c8c2c811f898d5530bfeb70fcb06f', '6f c4', ''),
	('KUSH testnet', '0000c763e402f2436da9ed36c7286f62c3f6e5dbafce9ff289bd43d7459327eb', '6f c4', ''),
	('LANA testnet', '00005f78276904fdf0cbd61b10b5330e915362c2457173d443ad46e08fa621ef', '6f c4', ''),
	('LBTC testnet', 'c3a67cf4b8f9782ac27e82610b4131fe0fe4ddfef07c7f7532643e841ef17f28', '6f c4', ''),
	('LEO testnet', '0000fd740a38215055ebf8cff390775524f03b7450673736a733330ebbd424d9', '42 4c', ''),
	('LINDA testnet', '00005862693a9c2692d3abb4d071f261c1c64db9824d89ae28d533e435f6d87c', '17 bb', ''),
	('LIR testnet', '79ddad49620b44108df81c845b676802214cf9bee54c9a6b69c0f071092ae405', '6f c4', ''),
	('LOG testnet', 'f5ae71e26c74beacc88382716aced69cddf3dffff24f384e1808905e0188f68f', '87 08', ''),
	('LUX testnet', '00000b773a72afd051c6fe34c6d9c8e1ba78b1556263c807a1ca7d7a200cda82', '30 3f', ''),
	('MAC testnet', '72059c481cc49a2941cc36bd0f070abfe1ccc6e329534602dbdef555547e895f', '35 05', 'tmc'),
	('MARX testnet', '000008da0e16960d6c2548da4831323b956d61370e2a3fdc5150188c5c478c49', '6f c4', ''),
	('MAX testnet', '0000000a23e3eb42dc87b61d4015c80ffd85471d34e2c7210c7ca63b78a58612', '7f 82', ''),
	('MAZA testnet', '000003ae7f631de18a457fa4fa078e6fa8aff38e258458f8189810de5d62cede', '58 bc', ''),
	('METAL testnet', '00004058932bc1698ce2d0cb1446d5bbf59414fa2d9e0d51f44007a229292510', '6f c4', ''),
	('MLM testnet', '247b208ebeb1ecd60df2c2884fa39c4e13ac17da56efdf0348e036363697ee75', '6e 73', ''),
	('MNX testnet', '6ef2e897f7acb347086f9860b2ad401f133fe1b103f77de771aac7b5e88cfe70', '6f c4', ''),
	('MOJO testnet', '00000647de02bbb1b56c568085024fbb79e2f27dba79ac20477fb2caae1a610d', '61 c4', ''),
	('MONA testnet', 'a2b106ceba3be0c6d097b2a6a6aacf9d638ba8258ae478158f449c321061e0b2', '6f c4', ''),
	('MONK testnet', '00000faeefd0e5c19a761b91689dc00e46a43974faf3c82d75bf4f57a771d9bc', '7f c4', ''),
	('MUE testnet', '00000c4e1485ee323e0dfab3c8afa871ceceff8822b9abe68005e22576d47a6f', '26 13', ''),
	('MXT testnet', 'be10a5eb2ff7c7f2c958826bc773b05748cf3c8c851744425e1af311ed36e502', '6f c4', ''),
	('NAV testnet', '0000a8003f8dd50820bd7885af42dd63d7be0c39c0f8433b3e9397a6ce7d7a5c', '6f c4', ''),
	('NEVA testnet', '005a03c21a8fd3cec753cd5d8bcb0b8b18071ee65f8c77af13e671c1bce771f4', '6f c4', ''),
	('NLC2 testnet', '0000834807c7b0f6e8772e7bee9b7cd3524e1211c196386f41b3fc20243b0dfa', '6f c4', ''),
	('NMC testnet', '00000007199508e34a9ff81e6ec0c477a4cccff2a4767a8eee39c11db367b008', '6f c4', 'tn'),
	('NYC testnet', '24463e4d3c625b0a9059f309044c2cf0d7e196cf2a6ecce901f24f681be33c8f', '71 c4', ''),
	('ODN testnet', '00000022fa47e5dcb5f9279a8e8631bf42da1f0b7076b9e8e6206549c82d5a44', '73 c4', ''),
	('OK testnet', '0000e3283629707a14a6c5f3297995095ac0e337b2af9bca1358d4788ed86169', '44 49', ''),
	('ONION testnet', '0000024e03c36fa1727092fd3093fc8526a126bd4607e3619fb04d3ab782fa0e', '6f c4', ''),
	('ORE testnet', '00000c0db74e7ed874ef2ad35c2401352326c1b4c58f5b7a5eaa2c22cac5c353', '8c 13', ''),
	('PAK testnet', '48ce59ea60dec70e478a07e2362f1bade9d7c025072a301121fcf3fd9ff84933', '6f c4', ''),
	('PART testnet', '0000594ada5310b367443ee0afd4fa3d0bbd5850ea4e33cdc7d6a904a7ec7c90', '76 7a', ''),
	('PHR testnet', 'fab709a0c107fe7cf6b0d552c514ef3228f9e0f107cd3c9b2fcea96512342cd8', '8b 13', 'tp'),
	('PINK testnet', '000076a007b949e5f8cdee6c18817d26bc224bfde575ce3f2ecb0dd000f7ec19', '37 c4', ''),
	('POLIS testnet', '0000009038aeaea86784e959b0b4002793adad39fc9d6f8789ed2edf99ad5c8b', '8c 13', ''),
	('PPC testnet', '00008d0d88095d31f6dbdbcf80f6e51f71adf2be15740301f5e05cc0f3b2d2c0', '6f c4', ''),
	('PROUD testnet', '00000d4d0549912423730a89e05b8f096591d32795b1612a0abd5c3541904ddf', '6f c4', ''),
	('PURA testnet', '00000622dfb4d5a2d83c43d60495419c82a0ee6659f210f5e8a0ed4ae7b40c59', '8c 13', ''),
	('PUT testnet', '0000c763e402f2436da9ed36c7286f62c3f6e5dbafce9ff289bd43d7459327eb', '6f c4', ''),
	('Q2C testnet', '2055f388b8bd5c6134272477eab7672af188fc70c55dbf3f6eedddf02d902aed', '77 c7', ''),
	('QBC testnet', '00000480b7d253fa603971195bae6b4fa10c65126c26c44c648ac2b5fc3fecbb', '6f c4', ''),
	('QTL testnet', '94a28d0a7ecf0f184eef21f8639ade99866f059e72bf9bfe0fe5491c424a9f1b', '78 c4', ''),
	('QTUM testnet', '0000e803ee215c0684ca0d2f9220594d3f828617972aad66feb2ba51f5e14222', '78 6e', ''),
	('RADS testnet', '0000dedd0118550f474631b30cfc8b9d260706d59ea89118d81d1a292a5681d9', '6e 81', ''),
	('RDD testnet', 'a12ac9bd4cd26262c53a6277aafc61fe9dfe1e2b05eaa1ca148a5be8b394e35a', '6f c4', ''),
	('REGA testnet', 'b78197f0e175697646db1f738edc1ffdcb30588ebe70e7e16026489076577061', '6f c4', ''),
	('RPC testnet', '0ab57c2e763aef69d99638ae0059ed157ed6d0181b9e35cf71e04401ef240fee', '7a c4', ''),
	('RUP testnet', '83b9153a393cb8b9c4857932f37b2c3fb8ce65077029b8f7e3b2db11a7fae0d1', '6f c4', ''),
	('RVN testnet', '000000055c6b201ac99ed634953f92bd52239f5b26e090ce3caab6ec81bec921', '6f c4', 'tr'),
	('SAK testnet', '0000014a2f2596b0dd200958581579705e718d9fbd74674a76688c4a16ee345b', '7f c7', ''),
	('SEQ testnet', '00000009cfa952b4f748c8cf7cdf975f89bce0a26a6a7e7c8cb33968bc20848e', '35 32', ''),
	('SIB testnet', '00000617791d0e19f524387f67e558b2a928b670b9a3b387ae003ad7f9093017', '7d 64', ''),
	('SKC testnet', '00000015f9fb4c1c9cc55ad08b6ec47fcce2b00bc482a2c48914ab6506daf439', '38 58', ''),
	('SMART testnet', '0000027235b5679bcd28c90d03d4bf1a9ba4c07c4efcc1c87d6c68cce25e6e5d', '41 15', ''),
	('SPD testnet', 'e133d1d3f584f1c3f561e7d0606fa87dabb869325a979c2a82e2f3943c0e3370', '55 17', ''),
	('SPK testnet', '000005f15ec2b9e4495efb539fb5b113338df946291cccd8dfd192bb68cd6dcf', '70 14', ''),
	('SRC testnet', '00000ddb5211c09372fef81d256f5afd98b4ba4e807dd664ee2829b30d84269d', '7f c7', ''),
	('STAK testnet', '000000cd747bd0b653e1fe417b60c1d9e990600cf2ff193404ea12c3ecb348b4', '7f 13', ''),
	('STRAT testnet', '00000e246d7b73b88c9ab55f2e5e94d9e22d471def3df5ea448f5576b1d156b9', '41 c4', ''),
	('SXC testnet', '73dc70a1698579360b62e724ecfeacfd938f45283162f3cf18f1b9eb3fc9fcd7', '7c c4', ''),
	('TAJ testnet', '00f8aa29160c44e912a3c45d05dfba13031c9b6e667b7368f788e23afd88db78', '6f c4', ''),
	('THC testnet', '000c20eb9b869a603d2251b26de94cadcf7a26677c5797cdb70f895cc2b9b19e', '6f c4', ''),
	('TOA testnet', '00000dcbbeda19169ce4ba73ca69babdffd47ccd5c6aafdce82974514c363447', '6f c4', ''),
	('TPAY testnet', '00002f40aaa035cf667855579231429fa53519286fef744f6cc346bf4327579c', '7f c4', ''),
	('TRC testnet', '00000000a48f093611895d7452e456b646d213d238e86dc2c0db7d15fe6c555d', '6f c4', ''),
	('TRK testnet', '0000076130e1a816bab8f26310839ab601305b2315dc3b8b1a250faa0cb1f9a8', '6d c4', ''),
	('UIS testnet', '79b11e9472e5876fa6b6fac3efd46d63ee19e6f700d9048364e0b4ddeab0b58b', '82 c0', ''),
	('UNO testnet', '000004aa8e535bedb2186a3c1c2f3b119e70c2f61286b15ec98a81021c3a4a0c', '44 1e', ''),
	('VIA testnet', '770aa712aa08fdcbdecc1c8df1b3e2d4e17a7cf6e63a28b785b32e74c96cb27d', '7f c4', ''),
	('VIDZ testnet', '1587a4a368eaaf2da693e727d3dfe44bfdb24d2e5a83529dabeae884349af09e', '6f c4', ''),
	('VISIO testnet', '2f647dd5a1a1eccec407aab62ba52cf07415502191db29c66d26d50042cbecc5', '6f c4', ''),
	('VRC testnet', '0000d90349e5898a5cb76775e93f8774138d48cd2d763c7707ce87d42af0f66a', '6f c4', ''),
	('VTA testnet', 'b5dca8039e300198e5fe7cd23bdd1728e2a444af34c447dbd0916fa3430a68c2', '6f c4', ''),
	('VTC testnet', 'cee8f24feb7a64c8f07916976aa4855decac79b6741a8ec2e32e2747497ad2c9', '4a c4', 'tvtc'),
	('WC testnet', '0000d4fbbd4e637754619fada409ceec6913541c4a542738fd1f8aae8947013b', '6f c4', ''),
	('XBTC21 testnet', '0000c763e402f2436da9ed36c7286f62c3f6e5dbafce9ff289bd43d7459327eb', '6f c4', ''),
	('XCT testnet', '00000000d3b1f74336bd21d7ef305a7561678a8e7ffd71ef19722727b2cc55fa', '6f c4', ''),
	('XJO testnet', '00000b82bf616429efb8ef55f10da775bf4a6ea54e72ce9c3d6510dd8af1616e', '53 0d', ''),
	('XMY testnet', '0000017ce2a79c8bddafbbe47c004aa92b20678c354b34085f62b762084b9788', '58 bc', ''),
	('XP testnet', '0000c763e402f2436da9ed36c7286f62c3f6e5dbafce9ff289bd43d7459327eb', '6f c4', ''),
	('XPM testnet', '221156cf301bc3585e72de34fe1efdb6fbd703bc27cfc468faa1cdd889d0efa0', '6f c4', ''),
	('XPTX testnet', '0000a52831c8bf218f8a3e6dfd53388ac1de5bfc5ddb048bf3494ec4ea43ca52', '75 37', ''),
	('XRA testnet', 'a0bb978c156bb39d79266ac6943d9da2ba9a76e847b5e1744aa59a3899f19ab8', '6f c4', ''),
	('XRE testnet', '00000093e2da5840ff57aba1b9ea8e1127471f2ac1c4e9d05ac2a250eb38a4d7', '6f c4', ''),
	('XSN testnet', '000005254b31cd4e41fdce02c5a571fe4b6ec6d65af0dc339a85bb749ee90763', '8c 13', ''),
	('XSPEC testnet', '00004351133a2c6c1f7277b0d684192b605bc62c03727bba81e4d20863944049', '7f c4', ''),
	('XVG testnet', '65b4e101cacf3e1e4f3a9237e3a74ffd1186e595d8b78fa8ea22c21ef5bf9347', '73 c6', ''),
	('XZC testnet', '7ac038c193c2158c428c59f9ae0c02a07115141c6e9dc244ae96132e99b4e642', '41 b2', ''),
	('YTN testnet', '00002a66f0c687f619934409d376c52fe721833f05940e4c20deaaa0122d7fb8', '70 c5', ''),
	('ZEN testnet', '03e1c4bb705c871bf9bfda3e74b7f8f86bff267993c215a89d5795e3708e5e1f', '2098 2092', ''),
	('ZENI testnet', '0000724595fb3b9609d441cbfb9577615c292abf07d996d3edabc48de843642d', '78 c4', ''),
	('ZET testnet', '000007717e2e2df52a9ff29b0771901c9c12f5cbb4914cdf0c8047b459bb21d8', '58 bc', ''),
	('ZOI testnet', '6283b7fafca969a803f6f539f5e8fb1a4f8a28fc1ec2106ad35b39354a4647e5', '41 b2', ''),
	('ZYD testnet', 'b78197f0e175697646db1f738edc1ffdcb30588ebe70e7e16026489076577061', '6f c4', ''),
	('ZZC testnet', '00000d1b5b53285ced1198145ba38d79aa0d3821b3d08fec5511926072e13068', '8c 13', ''),
	('DASH regtest', '000008ca1832a4baf228eb1553c03d3a2c8e02399550dd6ea8d65cec3ef23d2e', '8c 13', ''),
	('$PAC regtest', '084c58211fe102add2fb5c3976f14f997e3c27a3a6fd5ab15a1929f7b5db9d95', '78 0e', ''),
	('ACC regtest', '2ee0743d0bcb56e267faca7c41af850d8e756ea20fb6690716296efa92899b4d', '6f c4', ''),
	('ARC regtest', '62890b2e5ba197afc37d17fea3ffb3e207034a8290080cd3100976c36d14ff1a', '8c 13', ''),
	('ARG regtest', '63b92987ddc93808aa33dddc80b3e52948bdfffaf2420bf4cd9c5137b54ea37c', '6f c4', ''),
	('BLU regtest', '024163cbb8f1b810df06faf7e1e02809a717939d7ec0bf5fca3609bc30780e98', '24 26', ''),
	('BSD regtest', 'ae142a92fc1bc3506477d3fee69396a6f2d281802759585645009274df15810e', '6f c4', ''),
	('CHAN regtest', 'b116d4bdf434be82474a921a4b69f922c6ee2426b49688a230020d5aa2961346', '6f c4', ''),
	('CRC regtest', '0000037d4b8060928aab42001eb8e00c4efa744c24e311477a606918b5f77cee', '1c 58', ''),
	('DGB regtest', '4598a0f2b823aaf9e77ee6d5e46f1edb824191dcd48b08437b7cec17e6ae6e26', '7e 8c', 'dgbrt'),
	('ENT regtest', '60a4151bc509d3d85eeabc0b28fcbd115c4274cc07fd165fe6b69d73a476a7c2', '8c 13', ''),
	('FLO regtest', 'ec42fa26ca6dcb1103b59a1d24b161935ea4566f8d5736db8917d5b9a8dee0d7', '73 c6', ''),
	('FTC regtest', 'c797e583cd93b97b1370a687519606abebd2b84fc4294b0e7584f59187e23ebb', '6f c4', 'fcrt'),
	('FTO regtest', '418b3663e91147e6bdc6e4890da9a62075d435ead27abdaa2ae90b0230f82eed', '8c 13', ''),
	('FUNK regtest', 'e1ed9721cf5da89854037a22b541139ed427f301a49ab666f6de8ea49d8f75cf', '6f c4', ''),
	('GAME regtest', '2574af5d531ba2c7b1b2994de62ae356699cb579cd744cf5dc8a565fce6db638', '6f c4', ''),
	('GBX regtest', '00000dbc9aa1686b4dfb177300185c6a3e0b13d1d4d346c5bccdd19fdf9ebc5a', '70 14', ''),
	('GIN regtest', '5f8058aea61edae50983271d61c69161ca1ee90a556127aba1b18f414e3293b7', '8c 13', ''),
	('GLD regtest', '46ca35deafc8f494066bc82f05d7f850479f228ab9196cd659da5fad831122eb', '6f c4 3a', ''),
	('GLT regtest', '1ba3490ecf1653fbe7a53d1e0fb7e051c2a1c506d84f4dd3b01522544cd1fc6f', '6f c4', 'gtrt'),
	('GRLC regtest', 'e99da841b29de092a847214f1af5abf6ef38a50f607081b09692177555e5855e', '6f 3a', 'rgrlc'),
	('HTML regtest', '03c80d2399e1fe481a51e122ac55159a4e5fe635494a7fd368f3e440241fccb2', '78 6e', ''),
	('INN regtest', '49c6b0f73a20d64cdf082d8f2af630d0e7ec4179db631dda817c1be8f70a514b', '70 0a', ''),
	('LBC regtest', '6e3fcf1299d4ec5d79c3a4c91d624a4acf9e2e173d95a1a0504f677669687556', '6f c4', ''),
	('MAC regtest', '62214f698865bf3308a4cddec2a18c1e9a98f272189f696e0f99d5d1b137912b', '37 05', 'rmc'),
	('MONA regtest', '7543a69d7c2fcdb29a5ebec2fc064c074a35253b6f3072c8a749473aa590a29c', '6f c4', ''),
	('MUE regtest', '0000014536730b6914fb4ce0f3f53c3d204b6602d2637ac83a17eacb13725b53', '3d 45', ''),
	('NAV regtest', '0000ebc922e5172da588766084696ec50a62006231e1d0d5d1e83b6a9cfc6e3f', '6f c4', ''),
	('NLG regtest', '3e4b830e0f75f7b72060ae5ebcc22fdf5df57c7e2350a2669ac4f8a2d734e1bc', '3c 7a', ''),
	('OCC regtest', '03810e25d0f33fe8fcef2a49610d49543932f63036c11e0e2be30a870159fa9b', '6f c4', ''),
	('PART regtest', '6cd174536c0ada5bfa3b8fde16b98ae508fff6586f2ee24cf866867098f25907', '6f c4', ''),
	('POLIS regtest', '00000f3b4ec57f851b3706c056eda3120875896c9970495ae2efd49b46472a05', '8c 13', ''),
	('PURA regtest', '77383bab0ca55efa081834d1913d01a77764633e77979955a5f2be42dc6d7b19', '8c 13', ''),
	('QTUM regtest', '665ed5b402ac0b44efc37d8926332994363e8a7278b7ee9a58fb972efadae943', '78 6e', ''),
	('RVN regtest', '0ae5a91dc8c60c02f68cf6579e153d428b2298f231c89e96cbeb609ecc00d9a0', '6f c4', 'rcrt'),
	('SIB regtest', '000007bfa2866f77d1f22f9da7fda73ea3c5185dc156f4f6f8b3a3caed27247e', '7d 64', ''),
	('SKC regtest', '6620ff0f4b001bb6c6999d85a61f406a3b213a4ed0364d1b10a46596fcb09785', '6f c4', ''),
	('SPK regtest', '00000a584fb9211f6dc67cebc024138caa9e387274bf91400cbb2aa49c53ceca', '70 14', ''),
	('STAK regtest', '000002db0642636c786f756062dd7a92f35a2be1665816f8bfa33111ae902b37', '7a c4', ''),
	('SYS regtest', '0000140aa52b536eed2f54cb9590a959672c131bb5de1d934024d6c25c64df4f', '41 c4', ''),
	('TRC regtest', '5424a2e7fce169e6b9841d0b543a9c53ba111f3b31921b9fd768baa8ead4a8d2', '6f c4', ''),
	('UIS regtest', '2273ea4189b9aedb13f7051f0c42049bcb8d2549410a34d5d5d9eb1511c43268', '6f c4', ''),
	('VIA regtest', 'f0dae070f24fbc35311533a22aa85c0a616c84a1f22881612304d802acda286f', '6f c4', ''),
	('VIPS regtest', '00054237d8dc843bd3f7ab66e2b608cfbfbbeed213e30eca9ca8c627dc8aace5', '78 6e', ''),
	('VTC regtest', '2399c0b047ebbbd1650d66867206c97317027b1a1932bc6fc17ce833dc4a85ce', '6f c4', ''),
	('XRE regtest', '2354a397875b3f6ea74d7d0da969ec46cac2e3133c616e2624965e490c6539d7', '6f c4', ''),
	('XSN regtest', '7229c32afcd2400f71cd72f55955c73bd384e41ed2e290c5a0488d0e6a15ddb4', '8c 13', ''),
	('XZC regtest', '0080c7bf30bb2579ed9c93213475bf8fafc1f53807da908cde19cf405b9eb55b', '41 b2', ''),
	('YTN regtest', '7f84c3ff0d9c579380a6c8d9c9e4acd4425a3ade4a7df65d97138a89bc541361', '70 c5', ''),
	('ZEC regtest', '029f11d80ef9765602235e1bc9727e3eb6ba20839319f761fee920d63401e327', '1d25 1cba', ''),
	('ZZC regtest', '77cb77860975aaa299ba2ec6c9e8ae4c8550c1ffe9b89ef7b2f1a7a045b6a280', '8c 13', ''),
]

COIN = collections.namedtuple('COIN', 'name genesis versions hrp')
TABLE = [COIN(n, bytes.fromhex(g)[::-1], set(bytes.fromhex(x) for x in v.split()), h) for n, g, v, h in COINS]
BY_GENESIS = collections.defaultdict(list)
for _c in TABLE:
	BY_GENESIS[_c.genesis].append(_c)
HRPS = {c.hrp for c in TABLE if c.hrp}
VERSIONS = set().union(*(c.versions for c in TABLE))
# Groestlcoin (0x24), MaxCoin (0x6e, 0x70) and SmartCash (0x3f, 0x12) use a different address checksum hash
NO_CHECKSUM = {b'\x24', b'\x6e', b'\x70', b'\x3f', b'\x12'}
# coins whose genesis is shared by later forks: reported alone when a wallet has no addresses to compare
FORK_ORIGINS = {'BTC (Bitcoin)', 'LTC (Litecoin)', 'ZCL (Zclassic)'}
MAX_NAMES = 5

WALLET_RECORDS = {
	b'key', b'wkey', b'ckey', b'mkey', b'name', b'purpose', b'tx', b'version', b'minversion', b'defaultkey',
	b'pool', b'keymeta', b'hdchain', b'bestblock', b'bestblock_nomerkle', b'cscript', b'watchs', b'acentry',
	b'acc', b'orderposnext', b'setting', b'flags', b'destdata', b'zkey', b'czkey', b'sapzkey',
}

# Prefilter for the raw search: genesis hashes are split into 8 groups, one bit each. Table i maps a byte
# to the groups having that byte at position i. A position is a candidate if one group matches in all tables.
FILTER = [bytearray(256) for _ in range(8)]
for _n, _g in enumerate(BY_GENESIS):
	for _i, _t in enumerate(FILTER):
		_t[_g[_i]] |= 1 << _n % 8
RE_NONZERO = re.compile(rb'[^\x00]')
RE_NAME = re.compile(rb'(?:\x04name|\x07purpose|\x08destdata)([\x0e-\x7f])([0-9A-Za-z:]{14,127})', re.S)
# DER signature push inside a transaction, sighash byte is checked separately
RE_SIG = re.compile(rb'[\x46-\x49]\x30([\x43-\x46])\x02[\x1e-\x21]', re.S)


class Evidence:

	def __init__(self):
		self.genesis = None  # genesis hash found in the block locator
		self.unknown_genesis = None
		self.addresses = set()
		self.records = collections.Counter()
		self.forkid = 0  # signatures with SIGHASH_FORKID (BCH/BSV)
		self.raw = False


def b58_payload(s):
	n = 0
	for c in s:
		v = B58_MAP.get(c)
		if v is None:
			return None
		n = n * 58 + v
	raw = n.to_bytes((n.bit_length() + 7) // 8, 'big')
	raw = b'\x00' * (len(s) - len(s.lstrip('1'))) + raw
	return raw if len(raw) in (25, 26) else None


def classify_address(s):
	# returns ('v', version_bytes) or ('h', bech32_prefix) or ('c', cashaddr_prefix) or None
	low = s.lower()
	if ':' in s:
		prefix = low.split(':', 1)[0]
		return ('c', prefix) if prefix in ('bitcoincash', 'ecash', 'bchtest') else None
	pos = low.rfind('1')
	if pos > 0 and low[:pos] in HRPS and len(low) - pos > 38 and set(low[pos + 1:]) <= BECH32_CHARS:
		return ('h', low[:pos])
	raw = b58_payload(s)
	if raw is None:
		return None
	version = raw[:len(raw) - 24]
	good = hashlib.sha256(hashlib.sha256(raw[:-4]).digest()).digest()[:4] == raw[-4:]
	if good or version in NO_CHECKSUM:
		return ('v', version)
	return None


def read_compact(b, pos):
	if pos >= len(b):
		return None, pos
	n = b[pos]
	if n < 253:
		return n, pos + 1
	size = {253: 2, 254: 4, 255: 8}[n]
	if pos + 1 + size > len(b):
		return None, pos
	return int.from_bytes(b[pos + 1:pos + 1 + size], 'little'), pos + 1 + size


def handle_record(ev, key, value):
	n, pos = read_compact(key, 0)
	if not n or n > 32 or pos + n > len(key):
		return
	kind = key[pos:pos + n]
	pos += n
	if kind not in WALLET_RECORDS:
		return
	ev.records[kind] += 1
	if kind in (b'name', b'purpose', b'destdata'):
		n, pos = read_compact(key, pos)
		if n and pos + n <= len(key):
			ev.addresses.add(key[pos:pos + n].decode('latin-1'))
	elif kind in (b'bestblock', b'bestblock_nomerkle'):
		# CBlockLocator: int32 version, vector<uint256>, the last hash is the genesis block
		n, pos = read_compact(value, 4)
		if n and n < 1000 and pos + 32 * n <= len(value):
			hashes = [value[pos + 32 * i:pos + 32 * i + 32] for i in range(n)]
			known = [h for h in hashes if h in BY_GENESIS]
			if known:
				ev.genesis = known[-1]
			elif any(hashes[-1]):
				ev.unknown_genesis = hashes[-1]
	elif kind == b'tx':
		ev.forkid += count_forkid(value)


def count_forkid(data):
	count = 0
	for m in RE_SIG.finditer(data):
		# push length = DER length + 2 header bytes + 1 sighash byte
		end = m.start() + data[m.start()]
		if data[m.start()] == m.group(1)[0] + 3 and end < len(data) and data[end] in (0x41, 0x42, 0x43, 0xc1, 0xc2, 0xc3):
			count += 1
	return count


def read_overflow(f, order, pagesize, pgno, total, npages):
	if total > MAX_ITEM:
		return None
	out = bytearray()
	seen = set()
	while pgno and pgno < npages and pgno not in seen and len(out) < total:
		seen.add(pgno)
		f.seek(pgno * pagesize)
		page = f.read(pagesize)
		if len(page) < 26 or page[25] != P_OVERFLOW:
			return None
		used = struct.unpack_from(order + 'H', page, 22)[0]  # hf_offset = bytes used on page
		out += page[26:26 + used]
		pgno = struct.unpack_from(order + 'I', page, 16)[0]
	return bytes(out[:total]) if len(out) >= total else None


def read_item(f, order, page, offset, pagesize, npages):
	if offset < 26 or offset + 3 > len(page):
		return None
	length, kind = struct.unpack_from(order + 'HB', page, offset)
	kind &= 0x7f  # strip the deleted flag
	if kind == 1:
		return page[offset + 3:offset + 3 + length]
	if kind == 3 and offset + 12 <= len(page):
		pgno, total = struct.unpack_from(order + 'II', page, offset + 4)
		return read_overflow(f, order, pagesize, pgno, total, npages)
	return None


def scan_bdb(f, size, order, pagesize, ev, bar):
	npages = (size + pagesize - 1) // pagesize
	for pgno in range(npages):
		f.seek(pgno * pagesize)
		page = f.read(pagesize)
		bar.update(len(page))
		if len(page) < 26 or page[25] != P_LBTREE:
			continue
		entries = struct.unpack_from(order + 'H', page, 20)[0]
		if 26 + entries * 2 > len(page):
			continue
		index = struct.unpack_from(order + '%dH' % entries, page, 26)
		for i in range(0, entries - 1, 2):
			key = read_item(f, order, page, index[i], pagesize, npages)
			if not key:
				continue
			value = read_item(f, order, page, index[i + 1], pagesize, npages)
			handle_record(ev, key, value or b'')


def find_genesis(data):
	# yields the offset of each known genesis hash in data
	mask = -1
	for i, table in enumerate(FILTER):
		mask &= int.from_bytes(data[i:].translate(table), 'little')
	for m in RE_NONZERO.finditer(mask.to_bytes(len(data), 'little')):
		if data[m.start():m.start() + 32] in BY_GENESIS:
			yield m.start()


def scan_raw(f, ev):
	# fallback for damaged files: search bytes for genesis hashes and address records
	# take the most frequent genesis hash, unused page space can hold stale bytes
	f.seek(0)
	tail = b''
	hits = collections.Counter()
	while True:
		chunk = f.read(CHUNK)
		if not chunk:
			break
		data = tail + chunk
		for pos in find_genesis(data):
			if pos + 32 > len(tail):  # not counted in the previous chunk
				hits[data[pos:pos + 32]] += 1
		for m in RE_NAME.finditer(data):
			s = m.group(2)[:m.group(1)[0]].decode('latin-1')
			if classify_address(s):
				ev.addresses.add(s)
				ev.raw = True
		tail = data[-OVERLAP:]
	if hits:
		ev.genesis = hits.most_common(1)[0][0]
		ev.raw = True


def join_names(names):
	text = ' or '.join(names[:MAX_NAMES])
	return text + ' or %d others' % (len(names) - MAX_NAMES) if len(names) > MAX_NAMES else text


def decide(ev):
	# returns (coin, confidence, evidence)
	kinds = collections.Counter()
	for a in ev.addresses:
		k = classify_address(a)
		if k:
			kinds[k] += 1
	score = {}
	for c in TABLE:
		s = sum(n for (t, v), n in kinds.items() if (t == 'v' and v in c.versions) or (t == 'h' and v == c.hrp))
		if s:
			score[c.name] = s
	parts = []
	if ev.genesis:
		parts.append('genesis ' + ev.genesis[::-1].hex()[:16] + '...')
	elif ev.unknown_genesis:
		parts.append('unknown genesis ' + ev.unknown_genesis[::-1].hex())
	if kinds:
		names = {'v': 'version 0x', 'h': 'bech32 ', 'c': 'cashaddr '}
		parts.append('addresses ' + ', '.join(
			'%s%s x%d' % (names[t], v.hex() if t == 'v' else v, n) for (t, v), n in kinds.most_common(4)))
	if ev.forkid:
		parts.append('FORKID signatures x%d' % ev.forkid)
	if ev.raw:
		parts.append('raw scan')
	text = '; '.join(parts)

	if ev.genesis:
		cands = BY_GENESIS[ev.genesis]
	elif ev.unknown_genesis:
		return 'UNKNOWN coin (not BTC)', 'HIGH', text
	else:
		cands = [c for c in TABLE if c.name in score]
	if not cands:
		if ('c', 'ecash') in kinds:
			return 'XEC (eCash)', 'HIGH', text
		if ('c', 'bitcoincash') in kinds:
			return 'BCH (Bitcoin Cash)', 'HIGH', text
		if ('c', 'bchtest') in kinds:
			return 'BCH testnet', 'HIGH', text
		if kinds:
			return 'UNKNOWN coin (not BTC)', 'MEDIUM', text
		return 'UNKNOWN', 'NONE', text or 'no genesis hash and no addresses in file'

	best = max(score.get(c.name, 0) for c in cands)
	top = list(dict.fromkeys(c.name for c in cands if score.get(c.name, 0) == best))
	if ev.genesis:
		if best == 0 and any(t == 'v' for t, v in kinds):
			return 'UNKNOWN fork of ' + cands[0].name, 'MEDIUM', text
		confidence = 'HIGH' if len(cands) == 1 or (best and len(top) == 1) else 'MEDIUM'
		coin = top[0] if best == 0 and top[0] in FORK_ORIGINS else join_names(top)
	else:
		confidence = 'MEDIUM' if len(top) == 1 else 'LOW'
		coin = join_names(top)

	if ev.raw and confidence == 'HIGH':
		confidence = 'MEDIUM'
	if 'BTC testnet3' in top and ('c', 'bchtest') in kinds:
		return 'BCH testnet', 'HIGH', text
	if 'BTC (Bitcoin)' in top:
		# BCH, BSV and XEC share genesis and legacy address versions with BTC
		if ('c', 'ecash') in kinds:
			return 'XEC (eCash)', 'HIGH', text
		if ('c', 'bitcoincash') in kinds:
			return 'BCH (Bitcoin Cash)', 'HIGH', text
		if ev.forkid:
			return 'BCH or BSV or XEC (Bitcoin Cash family)', 'HIGH', text
	return coin, confidence, text


def identify(path, size, bar):
	# returns (coin, confidence, evidence) or None when the file is not a wallet database
	start = bar.n
	try:
		with open(path, 'rb') as f:
			head = f.read(512)
			is_wallet_name = 'wallet' in os.path.basename(path).lower()
			if head.startswith(SQLITE_MAGIC):
				return ('NOT BDB', 'NONE', 'SQLite database') if is_wallet_name else None
			order = None
			if len(head) >= 24:
				for o in '<>':
					if struct.unpack_from(o + 'I', head, 12)[0] == BTREE_MAGIC:
						order = o
			if order is None and not is_wallet_name:
				return None
			ev = Evidence()
			if order:
				pagesize = struct.unpack_from(order + 'I', head, 20)[0]
				if 512 <= pagesize <= 65536 and pagesize & (pagesize - 1) == 0:
					scan_bdb(f, size, order, pagesize, ev, bar)
			if not ev.genesis and not ev.unknown_genesis and not ev.addresses:
				scan_raw(f, ev)
			if order is None and not ev.raw:
				return 'NOT BDB', 'NONE', 'no BDB header and no wallet data'
			if order and not ev.records and not ev.raw:
				return 'NOT A WALLET', 'NONE', 'BDB file without wallet records'
			return decide(ev)
	except OSError as e:
		return 'ERROR', 'NONE', str(e)
	finally:
		bar.update(max(0, size - (bar.n - start)))


def main():
	if len(sys.argv) not in (2, 3):
		print('Usage: %s <folder> [output_file]' % os.path.basename(sys.argv[0]), file=sys.stderr)
		return 2
	folder = os.path.abspath(sys.argv[1])
	output = os.path.abspath(sys.argv[2] if len(sys.argv) == 3 else 'wallet_coins.txt')
	if not os.path.isdir(folder):
		print('Not a folder: ' + folder, file=sys.stderr)
		return 2
	if sys.stdout.isatty():
		os.system('cls' if os.name == 'nt' else 'clear')
	started = datetime.datetime.now()
	print('Script:  ' + os.path.abspath(__file__), flush=True)
	print('Input:   ' + folder, flush=True)
	print('Output:  ' + output, flush=True)
	print('Threads: 1', flush=True)
	print('Start:   ' + started.strftime('%Y-%m-%d %H:%M:%S'), flush=True)

	files = []
	for root, dirs, names in os.walk(folder):
		dirs.sort()
		for name in sorted(names):
			path = os.path.join(root, name)
			if path == output or not os.path.isfile(path):
				continue
			try:
				files.append((path, os.path.getsize(path)))
			except OSError as e:
				print('ERROR\t%s\t%s' % (path, e), file=sys.stderr, flush=True)

	totals = collections.Counter()
	skipped = 0
	with open(output, 'a', encoding='utf-8', errors='surrogateescape') as out:
		with tqdm(total=sum(s for _, s in files), unit='B', unit_scale=True, unit_divisor=1024) as bar:
			for path, size in files:
				result = identify(path, size, bar)
				if result is None:
					skipped += 1
					continue
				coin, confidence, evidence = result
				totals[coin] += 1
				line = '\t'.join((path, coin, confidence, evidence))
				tqdm.write(line.encode('utf-8', 'replace').decode('utf-8'), file=sys.stdout)
				sys.stdout.flush()
				out.write(line + '\n')
				out.flush()
				bar.set_postfix(found=sum(totals.values()))

	ended = datetime.datetime.now()
	print('', flush=True)
	for coin, n in totals.most_common():
		print('%6d  %s' % (n, coin), flush=True)
	print('%6d  other files skipped' % skipped, flush=True)
	print('Start:   ' + started.strftime('%Y-%m-%d %H:%M:%S'), flush=True)
	print('End:     ' + ended.strftime('%Y-%m-%d %H:%M:%S'), flush=True)
	print('Elapsed: ' + str(ended - started).split('.')[0], flush=True)
	print('\a', end='', file=sys.stderr, flush=True)
	return 0


if __name__ == '__main__':
	sys.exit(main())

