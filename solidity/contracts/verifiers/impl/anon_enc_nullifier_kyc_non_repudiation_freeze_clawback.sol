// SPDX-License-Identifier: GPL-3.0
/*
    Copyright 2021 0KIMS association.

    This file is generated with [snarkJS](https://github.com/iden3/snarkjs).

    snarkJS is a free software: you can redistribute it and/or modify it
    under the terms of the GNU General Public License as published by
    the Free Software Foundation, either version 3 of the License, or
    (at your option) any later version.

    snarkJS is distributed in the hope that it will be useful, but WITHOUT
    ANY WARRANTY; without even the implied warranty of MERCHANTABILITY
    or FITNESS FOR A PARTICULAR PURPOSE. See the GNU General Public
    License for more details.

    You should have received a copy of the GNU General Public License
    along with snarkJS. If not, see <https://www.gnu.org/licenses/>.
*/

pragma solidity >=0.7.0 <0.9.0;

contract Verifier_AnonEncNullifierKycNonRepudiationFreezeClawback {
    // Scalar field size
    uint256 constant r    = 21888242871839275222246405745257275088548364400416034343698204186575808495617;
    // Base field size
    uint256 constant q   = 21888242871839275222246405745257275088696311157297823662689037894645226208583;

    // Verification Key data
    uint256 constant alphax  = 20491192805390485299153009773594534940189261866228447918068658471970481763042;
    uint256 constant alphay  = 9383485363053290200918347156157836566562967994039712273449902621266178545958;
    uint256 constant betax1  = 4252822878758300859123897981450591353533073413197771768651442665752259397132;
    uint256 constant betax2  = 6375614351688725206403948262868962793625744043794305715222011528459656738731;
    uint256 constant betay1  = 21847035105528745403288232691147584728191162732299865338377159692350059136679;
    uint256 constant betay2  = 10505242626370262277552901082094356697409835680220590971873171140371331206856;
    uint256 constant gammax1 = 11559732032986387107991004021392285783925812861821192530917403151452391805634;
    uint256 constant gammax2 = 10857046999023057135944570762232829481370756359578518086990519993285655852781;
    uint256 constant gammay1 = 4082367875863433681332203403145435568316851327593401208105741076214120093531;
    uint256 constant gammay2 = 8495653923123431417604973247489272438418190587263600148770280649306958101930;
    uint256 constant deltax1 = 11559732032986387107991004021392285783925812861821192530917403151452391805634;
    uint256 constant deltax2 = 10857046999023057135944570762232829481370756359578518086990519993285655852781;
    uint256 constant deltay1 = 4082367875863433681332203403145435568316851327593401208105741076214120093531;
    uint256 constant deltay2 = 8495653923123431417604973247489272438418190587263600148770280649306958101930;

    
    uint256 constant IC0x = 4656053284944565655103961839782814382413627921771153046644560808061029972293;
    uint256 constant IC0y = 9687294899273050742014206735558258768522415125424715116524739927973027752348;
    
    uint256 constant IC1x = 3677885374300522139459138947454712508938791495332818827821276039869746136762;
    uint256 constant IC1y = 6690688257347812243662926659743368781428535333378577312100097948280607205319;
    
    uint256 constant IC2x = 17090412010482088372667163645391167581960844489140192637079820317436652425698;
    uint256 constant IC2y = 15572445035021984471709541744318013159240508266433309061395432134035159775886;
    
    uint256 constant IC3x = 8656635897111058865745249197880253436073577914282389627470562480057931232839;
    uint256 constant IC3y = 8267789134270317915430794767607953189572501000835396395998277864092489756074;
    
    uint256 constant IC4x = 3699700800594183346850976083716611493425773157295843799040194064857456600799;
    uint256 constant IC4y = 8730491931306699734199134292554168691431940361654416190499131274605090976426;
    
    uint256 constant IC5x = 14757943895588997466267955147235224355204994426373876112470838816701430138114;
    uint256 constant IC5y = 10656045883061874643921665430095232841396052434693096309419262332228895894801;
    
    uint256 constant IC6x = 17963313188410879170575579935829428620181713232254417705385866236949680871031;
    uint256 constant IC6y = 14269593951424098449551630470316348547634340725124003417806706480201294479716;
    
    uint256 constant IC7x = 9955667750738678006249945496524834869865104143536232763052698796424023887462;
    uint256 constant IC7y = 9891705880814542282723235911688239368718580769803288074326915579255622154910;
    
    uint256 constant IC8x = 9611722391265716427493322099722698623593371278753923050770769604532988823990;
    uint256 constant IC8y = 2444346244702396117537401562816774372855459830747069639654876695723769814505;
    
    uint256 constant IC9x = 18327471641888748244294039984849588944235143043192885166131272558202545064775;
    uint256 constant IC9y = 11362175651233120129229605143422939124069007106396378437513288451000497808535;
    
    uint256 constant IC10x = 6169875486180923820311966354885641276727584088742274608916096162008331742194;
    uint256 constant IC10y = 6642366853189242213076350612676219207268330226159566860776066058761065029922;
    
    uint256 constant IC11x = 11012834261974241704130303105132619596743045118676505057976781812450787698014;
    uint256 constant IC11y = 21861899384948592367082292031320687707254135464455241242067865375228757970672;
    
    uint256 constant IC12x = 6051885283348297726072674715156206127090404600992582091622083324220557112588;
    uint256 constant IC12y = 21184513360822205581767164091430224095538852162070854919787237891428771069483;
    
    uint256 constant IC13x = 3007875957016718280344532465732307723468764297783841567119661701779514927960;
    uint256 constant IC13y = 9593962996815848396083057691716165107910115648779096406991264693020044089215;
    
    uint256 constant IC14x = 3750732369083938665928955902484023481225197141863732456737601162245773522158;
    uint256 constant IC14y = 18769603731151416697016566566714425659340922231788603415624401405465890401246;
    
    uint256 constant IC15x = 3095552765315329051493683046397569891705768812027639642904237513062180649941;
    uint256 constant IC15y = 4442793587581951198214111281951150564036957905485185325173077002598509921556;
    
    uint256 constant IC16x = 19845919022668535886859962683035996608351461290772153572506431694126729918622;
    uint256 constant IC16y = 5489177527114531679172774336438307541746337615577800493073182467657345134861;
    
    uint256 constant IC17x = 9762203865521732340740430453296436289696684297680381851776954416378316504524;
    uint256 constant IC17y = 1581298007257124630996548258227486865186530251090196038558760363948753158236;
    
    uint256 constant IC18x = 9132203334705423993746494357401680436420499269044525829023669044685625676447;
    uint256 constant IC18y = 4959998071250199919718853994932687217644634490645377945020281320527994029502;
    
    uint256 constant IC19x = 11189831070319245073593057510691976802588161975675590252407582204711668810246;
    uint256 constant IC19y = 5836089261423508625989707650974179590081841716987091387284579288760524929570;
    
    uint256 constant IC20x = 821047817566218567518933068535642719747817041277449457455128576078751358314;
    uint256 constant IC20y = 19371876214737706955976487658012862461992406365290106683461785691300809142043;
    
    uint256 constant IC21x = 11945944310295304971281022118572411779223704666596483107595118750524005706074;
    uint256 constant IC21y = 17970011301920595993862735368011745813220168275072175722560145875288790325575;
    
    uint256 constant IC22x = 21321518193607486613054157715647212833155889042630705784194848017647462067625;
    uint256 constant IC22y = 499126172631429350569360765085557084207070256299552013075776737754715929415;
    
    uint256 constant IC23x = 15742654715148302110974654215021182743808988299370920414683218477259761975199;
    uint256 constant IC23y = 18552134005749481535564837794414650927122311953620097268754955942445219123777;
    
    uint256 constant IC24x = 2140483275374756263611614388071779671868412414748581909929577786693367140829;
    uint256 constant IC24y = 20293088325917106111022750555980558018971048865264551650306301568448827438505;
    
    uint256 constant IC25x = 11969470053358795401548380145686571593459154460527424419490692678698482583759;
    uint256 constant IC25y = 6887038624159676189679951879894572538912789238334499871253977794411848346445;
    
    uint256 constant IC26x = 20550920429302543928697148797330967509015227460336340389675000470609790751617;
    uint256 constant IC26y = 10984228760247560386837576925171338487448189996305955827891957356552697577171;
    
    uint256 constant IC27x = 11923495779456641006476627565745890804727533672907402572383054840324480002626;
    uint256 constant IC27y = 11675796959550611184571170979547106952707557519716496769764125757271405623713;
    
    uint256 constant IC28x = 10645439112204006739393959018851937046243371081231681193389319847628523689754;
    uint256 constant IC28y = 16578774105543844855093622333764564859368121234408519695203030037696816521755;
    
    uint256 constant IC29x = 17209163191515013969096139532831659399274681497433948359955532198550902574748;
    uint256 constant IC29y = 15755352238548059146723268135995744227563286173624869530577631032589200904965;
    
    uint256 constant IC30x = 16306431413691768118042782336480013186768905584211300881658734837658976459780;
    uint256 constant IC30y = 11328395595420216706328491358131668000927622646397378550505355478314821731496;
    
    uint256 constant IC31x = 10800284104518358215579306187502700272160886995718333900993244579026974092105;
    uint256 constant IC31y = 2724434587900951649857820767414922378691528485073696043910466546104771594159;
    
    uint256 constant IC32x = 563028773754960695982309863207957484160445906452554746960489270694846451025;
    uint256 constant IC32y = 16800124862358057349515820677890562404644274261351740637141210035909857575088;
    
    uint256 constant IC33x = 15165678373798979886273226208421675527666279617099166254845657063047071388488;
    uint256 constant IC33y = 19893392088336817565366629091588772754308110769402626623376344020649411908443;
    
    uint256 constant IC34x = 12962393676896256012528118485689481924618895157629839360489185166351964895175;
    uint256 constant IC34y = 11590747019992884046718519698602112151682668391198602681638823820324272157244;
    
    uint256 constant IC35x = 18760846924213684413416531345671846438013716641486307955817547275598382553377;
    uint256 constant IC35y = 9702953176611726526691780940700184499966552717580381573635669086622846489431;
    
    uint256 constant IC36x = 8245775201650465391309846149577014423085592611816275699985465152455765401441;
    uint256 constant IC36y = 12586843438446542241243494955550451492892873909057539266404419596487033349761;
    
    uint256 constant IC37x = 21492366621604864651811624112055341782686758897560623221470800210902920022141;
    uint256 constant IC37y = 9927079746075531896265008350321406358868560561404828014554585310392451633103;
    
    uint256 constant IC38x = 5970479845968747630124044877124179254470167881296563077879786555970714437267;
    uint256 constant IC38y = 16414716114886813059294728680093015679730814415059802219283815346402280764282;
    
    uint256 constant IC39x = 20959696015828593361103008500797928415354463741950778194990197292558607798729;
    uint256 constant IC39y = 4267171163148251373072462452909697818077468396270484301861897439486466971325;
    
    uint256 constant IC40x = 8984617435334919495925798174421091305916035918070581407561703818779398373550;
    uint256 constant IC40y = 8048351023075647378929483941464325925408798987273130482890649459079315585970;
    
    uint256 constant IC41x = 17730811174313329024013073554786289815797663194829965254481133573911478536946;
    uint256 constant IC41y = 765415523003598839368933169364401444181173938446661068565291331061117957193;
    
    uint256 constant IC42x = 6455950885189177419494642868597415895245464749442939567097233779707483215684;
    uint256 constant IC42y = 6172513528530321727915667800894796768112649606077421669334501514589128089444;
    
    uint256 constant IC43x = 16339742651730787823430943024787921832840107526021527873124347735743230318921;
    uint256 constant IC43y = 19312513239445966144059065075022622274413231474128330835018089865916614200246;
    
    uint256 constant IC44x = 1660483455673257312107268608916955294461770012316830375177536056226045174454;
    uint256 constant IC44y = 9289957377461667802459034257740067825558266800702818318378367172390339467190;
    
    uint256 constant IC45x = 3206027557438513318125573726681049344624989640901797436479085030991396202542;
    uint256 constant IC45y = 6151786912776836461585753326355786198786751623536886070897001571422075877801;
    
    uint256 constant IC46x = 21697910594982571835638919874073459477893893646949006082213893917814347337178;
    uint256 constant IC46y = 11553117801242784199431479520314418580393191725187211964637334435706293991512;
    
    uint256 constant IC47x = 3428469253863139947527632915751562977765402602502278533289531961286607839155;
    uint256 constant IC47y = 6468997320990089999333363701445961264426149157585768714123492352912890338353;
    
    uint256 constant IC48x = 7425099640958029949608965388048357055277221993609242391498602941228036620627;
    uint256 constant IC48y = 15446672100483239273503956991963264648733749631840477409384369402835092928930;
    
    uint256 constant IC49x = 492131854311206746337912937934057379781576812067698587408741554300807999803;
    uint256 constant IC49y = 17323951479664812832960888304754948211261602461297549562333669917768051114666;
    
    uint256 constant IC50x = 7299828818337967902663829898373896946803044157475836034482095952046088059175;
    uint256 constant IC50y = 1016105778001153006569583819748215660440581392273723405938223167341142056198;
    
    uint256 constant IC51x = 8738759509591832891186161108878279720473615907918188020181319515206114023881;
    uint256 constant IC51y = 17294548525629667653132690405501381054316987402958255012712523735550523379736;
    
    uint256 constant IC52x = 17860891722088109510676044204088538810915079510174302144916027231689703767207;
    uint256 constant IC52y = 16801337751213228688483147403105995234524005193743111177513623088993238049385;
    
    uint256 constant IC53x = 18532715010243695929459921067078149221722358778321324903692068519051749495612;
    uint256 constant IC53y = 20249998199176662971964197941337140586070809451884152911352405047338668604870;
    
    uint256 constant IC54x = 3902838268236356825437621188441127156788917779369342887364167435084808326096;
    uint256 constant IC54y = 9407979286290515982988632615335338747804895704641432359025563417517506858312;
    
    uint256 constant IC55x = 8222160479369136171690919929066705574797378215006666522831164497567399507918;
    uint256 constant IC55y = 9644977898146104704195727310104040920312764043188800168415107000415898017339;
    
    uint256 constant IC56x = 4581964224026379789525741385065446887373891381882138487642277266204772795681;
    uint256 constant IC56y = 7875485411714007596392614508888598252611380254700110453649343214096319207373;
    
    uint256 constant IC57x = 17877229779078335200244970846517520082712610283101482955007862135509462597575;
    uint256 constant IC57y = 20654085796194308862679078847641781870804627225243704205243934603424752468819;
    
    uint256 constant IC58x = 20012573172497861125138225084856055988149761714330140360779045220072050334988;
    uint256 constant IC58y = 11975540753998613161694623336911711935563431914221022367940145516457077395425;
    
 
    // Memory data
    uint16 constant pVk = 0;
    uint16 constant pPairing = 128;

    uint16 constant pLastMem = 896;

    function verifyProof(uint[2] calldata _pA, uint[2][2] calldata _pB, uint[2] calldata _pC, uint[58] calldata _pubSignals) public view returns (bool) {
        assembly {
            function checkField(v) {
                if iszero(lt(v, r)) {
                    mstore(0, 0)
                    return(0, 0x20)
                }
            }
            
            // G1 function to multiply a G1 value(x,y) to value in an address
            function g1_mulAccC(pR, x, y, s) {
                let success
                let mIn := mload(0x40)
                mstore(mIn, x)
                mstore(add(mIn, 32), y)
                mstore(add(mIn, 64), s)

                success := staticcall(sub(gas(), 2000), 7, mIn, 96, mIn, 64)

                if iszero(success) {
                    mstore(0, 0)
                    return(0, 0x20)
                }

                mstore(add(mIn, 64), mload(pR))
                mstore(add(mIn, 96), mload(add(pR, 32)))

                success := staticcall(sub(gas(), 2000), 6, mIn, 128, pR, 64)

                if iszero(success) {
                    mstore(0, 0)
                    return(0, 0x20)
                }
            }

            function checkPairing(pA, pB, pC, pubSignals, pMem) -> isOk {
                let _pPairing := add(pMem, pPairing)
                let _pVk := add(pMem, pVk)

                mstore(_pVk, IC0x)
                mstore(add(_pVk, 32), IC0y)

                // Compute the linear combination vk_x
                
                g1_mulAccC(_pVk, IC1x, IC1y, calldataload(add(pubSignals, 0)))
                
                g1_mulAccC(_pVk, IC2x, IC2y, calldataload(add(pubSignals, 32)))
                
                g1_mulAccC(_pVk, IC3x, IC3y, calldataload(add(pubSignals, 64)))
                
                g1_mulAccC(_pVk, IC4x, IC4y, calldataload(add(pubSignals, 96)))
                
                g1_mulAccC(_pVk, IC5x, IC5y, calldataload(add(pubSignals, 128)))
                
                g1_mulAccC(_pVk, IC6x, IC6y, calldataload(add(pubSignals, 160)))
                
                g1_mulAccC(_pVk, IC7x, IC7y, calldataload(add(pubSignals, 192)))
                
                g1_mulAccC(_pVk, IC8x, IC8y, calldataload(add(pubSignals, 224)))
                
                g1_mulAccC(_pVk, IC9x, IC9y, calldataload(add(pubSignals, 256)))
                
                g1_mulAccC(_pVk, IC10x, IC10y, calldataload(add(pubSignals, 288)))
                
                g1_mulAccC(_pVk, IC11x, IC11y, calldataload(add(pubSignals, 320)))
                
                g1_mulAccC(_pVk, IC12x, IC12y, calldataload(add(pubSignals, 352)))
                
                g1_mulAccC(_pVk, IC13x, IC13y, calldataload(add(pubSignals, 384)))
                
                g1_mulAccC(_pVk, IC14x, IC14y, calldataload(add(pubSignals, 416)))
                
                g1_mulAccC(_pVk, IC15x, IC15y, calldataload(add(pubSignals, 448)))
                
                g1_mulAccC(_pVk, IC16x, IC16y, calldataload(add(pubSignals, 480)))
                
                g1_mulAccC(_pVk, IC17x, IC17y, calldataload(add(pubSignals, 512)))
                
                g1_mulAccC(_pVk, IC18x, IC18y, calldataload(add(pubSignals, 544)))
                
                g1_mulAccC(_pVk, IC19x, IC19y, calldataload(add(pubSignals, 576)))
                
                g1_mulAccC(_pVk, IC20x, IC20y, calldataload(add(pubSignals, 608)))
                
                g1_mulAccC(_pVk, IC21x, IC21y, calldataload(add(pubSignals, 640)))
                
                g1_mulAccC(_pVk, IC22x, IC22y, calldataload(add(pubSignals, 672)))
                
                g1_mulAccC(_pVk, IC23x, IC23y, calldataload(add(pubSignals, 704)))
                
                g1_mulAccC(_pVk, IC24x, IC24y, calldataload(add(pubSignals, 736)))
                
                g1_mulAccC(_pVk, IC25x, IC25y, calldataload(add(pubSignals, 768)))
                
                g1_mulAccC(_pVk, IC26x, IC26y, calldataload(add(pubSignals, 800)))
                
                g1_mulAccC(_pVk, IC27x, IC27y, calldataload(add(pubSignals, 832)))
                
                g1_mulAccC(_pVk, IC28x, IC28y, calldataload(add(pubSignals, 864)))
                
                g1_mulAccC(_pVk, IC29x, IC29y, calldataload(add(pubSignals, 896)))
                
                g1_mulAccC(_pVk, IC30x, IC30y, calldataload(add(pubSignals, 928)))
                
                g1_mulAccC(_pVk, IC31x, IC31y, calldataload(add(pubSignals, 960)))
                
                g1_mulAccC(_pVk, IC32x, IC32y, calldataload(add(pubSignals, 992)))
                
                g1_mulAccC(_pVk, IC33x, IC33y, calldataload(add(pubSignals, 1024)))
                
                g1_mulAccC(_pVk, IC34x, IC34y, calldataload(add(pubSignals, 1056)))
                
                g1_mulAccC(_pVk, IC35x, IC35y, calldataload(add(pubSignals, 1088)))
                
                g1_mulAccC(_pVk, IC36x, IC36y, calldataload(add(pubSignals, 1120)))
                
                g1_mulAccC(_pVk, IC37x, IC37y, calldataload(add(pubSignals, 1152)))
                
                g1_mulAccC(_pVk, IC38x, IC38y, calldataload(add(pubSignals, 1184)))
                
                g1_mulAccC(_pVk, IC39x, IC39y, calldataload(add(pubSignals, 1216)))
                
                g1_mulAccC(_pVk, IC40x, IC40y, calldataload(add(pubSignals, 1248)))
                
                g1_mulAccC(_pVk, IC41x, IC41y, calldataload(add(pubSignals, 1280)))
                
                g1_mulAccC(_pVk, IC42x, IC42y, calldataload(add(pubSignals, 1312)))
                
                g1_mulAccC(_pVk, IC43x, IC43y, calldataload(add(pubSignals, 1344)))
                
                g1_mulAccC(_pVk, IC44x, IC44y, calldataload(add(pubSignals, 1376)))
                
                g1_mulAccC(_pVk, IC45x, IC45y, calldataload(add(pubSignals, 1408)))
                
                g1_mulAccC(_pVk, IC46x, IC46y, calldataload(add(pubSignals, 1440)))
                
                g1_mulAccC(_pVk, IC47x, IC47y, calldataload(add(pubSignals, 1472)))
                
                g1_mulAccC(_pVk, IC48x, IC48y, calldataload(add(pubSignals, 1504)))
                
                g1_mulAccC(_pVk, IC49x, IC49y, calldataload(add(pubSignals, 1536)))
                
                g1_mulAccC(_pVk, IC50x, IC50y, calldataload(add(pubSignals, 1568)))
                
                g1_mulAccC(_pVk, IC51x, IC51y, calldataload(add(pubSignals, 1600)))
                
                g1_mulAccC(_pVk, IC52x, IC52y, calldataload(add(pubSignals, 1632)))
                
                g1_mulAccC(_pVk, IC53x, IC53y, calldataload(add(pubSignals, 1664)))
                
                g1_mulAccC(_pVk, IC54x, IC54y, calldataload(add(pubSignals, 1696)))
                
                g1_mulAccC(_pVk, IC55x, IC55y, calldataload(add(pubSignals, 1728)))
                
                g1_mulAccC(_pVk, IC56x, IC56y, calldataload(add(pubSignals, 1760)))
                
                g1_mulAccC(_pVk, IC57x, IC57y, calldataload(add(pubSignals, 1792)))
                
                g1_mulAccC(_pVk, IC58x, IC58y, calldataload(add(pubSignals, 1824)))
                

                // -A
                mstore(_pPairing, calldataload(pA))
                mstore(add(_pPairing, 32), mod(sub(q, calldataload(add(pA, 32))), q))

                // B
                mstore(add(_pPairing, 64), calldataload(pB))
                mstore(add(_pPairing, 96), calldataload(add(pB, 32)))
                mstore(add(_pPairing, 128), calldataload(add(pB, 64)))
                mstore(add(_pPairing, 160), calldataload(add(pB, 96)))

                // alpha1
                mstore(add(_pPairing, 192), alphax)
                mstore(add(_pPairing, 224), alphay)

                // beta2
                mstore(add(_pPairing, 256), betax1)
                mstore(add(_pPairing, 288), betax2)
                mstore(add(_pPairing, 320), betay1)
                mstore(add(_pPairing, 352), betay2)

                // vk_x
                mstore(add(_pPairing, 384), mload(add(pMem, pVk)))
                mstore(add(_pPairing, 416), mload(add(pMem, add(pVk, 32))))


                // gamma2
                mstore(add(_pPairing, 448), gammax1)
                mstore(add(_pPairing, 480), gammax2)
                mstore(add(_pPairing, 512), gammay1)
                mstore(add(_pPairing, 544), gammay2)

                // C
                mstore(add(_pPairing, 576), calldataload(pC))
                mstore(add(_pPairing, 608), calldataload(add(pC, 32)))

                // delta2
                mstore(add(_pPairing, 640), deltax1)
                mstore(add(_pPairing, 672), deltax2)
                mstore(add(_pPairing, 704), deltay1)
                mstore(add(_pPairing, 736), deltay2)


                let success := staticcall(sub(gas(), 2000), 8, _pPairing, 768, _pPairing, 0x20)

                isOk := and(success, mload(_pPairing))
            }

            let pMem := mload(0x40)
            mstore(0x40, add(pMem, pLastMem))

            // Validate that all evaluations ∈ F
            
            checkField(calldataload(add(_pubSignals, 0)))
            
            checkField(calldataload(add(_pubSignals, 32)))
            
            checkField(calldataload(add(_pubSignals, 64)))
            
            checkField(calldataload(add(_pubSignals, 96)))
            
            checkField(calldataload(add(_pubSignals, 128)))
            
            checkField(calldataload(add(_pubSignals, 160)))
            
            checkField(calldataload(add(_pubSignals, 192)))
            
            checkField(calldataload(add(_pubSignals, 224)))
            
            checkField(calldataload(add(_pubSignals, 256)))
            
            checkField(calldataload(add(_pubSignals, 288)))
            
            checkField(calldataload(add(_pubSignals, 320)))
            
            checkField(calldataload(add(_pubSignals, 352)))
            
            checkField(calldataload(add(_pubSignals, 384)))
            
            checkField(calldataload(add(_pubSignals, 416)))
            
            checkField(calldataload(add(_pubSignals, 448)))
            
            checkField(calldataload(add(_pubSignals, 480)))
            
            checkField(calldataload(add(_pubSignals, 512)))
            
            checkField(calldataload(add(_pubSignals, 544)))
            
            checkField(calldataload(add(_pubSignals, 576)))
            
            checkField(calldataload(add(_pubSignals, 608)))
            
            checkField(calldataload(add(_pubSignals, 640)))
            
            checkField(calldataload(add(_pubSignals, 672)))
            
            checkField(calldataload(add(_pubSignals, 704)))
            
            checkField(calldataload(add(_pubSignals, 736)))
            
            checkField(calldataload(add(_pubSignals, 768)))
            
            checkField(calldataload(add(_pubSignals, 800)))
            
            checkField(calldataload(add(_pubSignals, 832)))
            
            checkField(calldataload(add(_pubSignals, 864)))
            
            checkField(calldataload(add(_pubSignals, 896)))
            
            checkField(calldataload(add(_pubSignals, 928)))
            
            checkField(calldataload(add(_pubSignals, 960)))
            
            checkField(calldataload(add(_pubSignals, 992)))
            
            checkField(calldataload(add(_pubSignals, 1024)))
            
            checkField(calldataload(add(_pubSignals, 1056)))
            
            checkField(calldataload(add(_pubSignals, 1088)))
            
            checkField(calldataload(add(_pubSignals, 1120)))
            
            checkField(calldataload(add(_pubSignals, 1152)))
            
            checkField(calldataload(add(_pubSignals, 1184)))
            
            checkField(calldataload(add(_pubSignals, 1216)))
            
            checkField(calldataload(add(_pubSignals, 1248)))
            
            checkField(calldataload(add(_pubSignals, 1280)))
            
            checkField(calldataload(add(_pubSignals, 1312)))
            
            checkField(calldataload(add(_pubSignals, 1344)))
            
            checkField(calldataload(add(_pubSignals, 1376)))
            
            checkField(calldataload(add(_pubSignals, 1408)))
            
            checkField(calldataload(add(_pubSignals, 1440)))
            
            checkField(calldataload(add(_pubSignals, 1472)))
            
            checkField(calldataload(add(_pubSignals, 1504)))
            
            checkField(calldataload(add(_pubSignals, 1536)))
            
            checkField(calldataload(add(_pubSignals, 1568)))
            
            checkField(calldataload(add(_pubSignals, 1600)))
            
            checkField(calldataload(add(_pubSignals, 1632)))
            
            checkField(calldataload(add(_pubSignals, 1664)))
            
            checkField(calldataload(add(_pubSignals, 1696)))
            
            checkField(calldataload(add(_pubSignals, 1728)))
            
            checkField(calldataload(add(_pubSignals, 1760)))
            
            checkField(calldataload(add(_pubSignals, 1792)))
            
            checkField(calldataload(add(_pubSignals, 1824)))
            

            // Validate all evaluations
            let isValid := checkPairing(_pA, _pB, _pC, _pubSignals, pMem)

            mstore(0, isValid)
             return(0, 0x20)
         }
     }
 }
