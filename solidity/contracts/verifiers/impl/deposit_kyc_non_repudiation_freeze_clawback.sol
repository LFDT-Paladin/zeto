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

contract Verifier_DepositKycNonRepudiationFreezeClawback {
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

    
    uint256 constant IC0x = 3125719442885751084126901661421553133638338880132845972202922197666639966110;
    uint256 constant IC0y = 8818506471719967425347422410793524116022852895970067700829524184267665280096;
    
    uint256 constant IC1x = 14215166918274228717213289160064825154707987267752982143428737802507883672836;
    uint256 constant IC1y = 11106557840698190640164227240800575309768772474921771285533238123204179632239;
    
    uint256 constant IC2x = 3754294989855819494064420831183795663760992978789973068690161447007462822001;
    uint256 constant IC2y = 16398282870711154133400447439983264241119525559020649332457945604426858345935;
    
    uint256 constant IC3x = 13280194745659009035284354505503344534684887660920866670038162969743244409012;
    uint256 constant IC3y = 10919217214773794960301973054371002429836509106616960149563580684957675354034;
    
    uint256 constant IC4x = 4373822269327997863066790649334724431616473738938348657649747249148682053542;
    uint256 constant IC4y = 12018494485867897674842484544966006139575683206623858299468099534052604091537;
    
    uint256 constant IC5x = 8409780329034529410073214571867746072747937278406362708260910426104348913588;
    uint256 constant IC5y = 15227859293745603311775447715086593130411317705730870409246869041979833557675;
    
    uint256 constant IC6x = 21754562523638609729601526346931278005225130560334112965580212133656952886298;
    uint256 constant IC6y = 12220492558695145536792726039182871559844500345135729208757856881297167049065;
    
    uint256 constant IC7x = 17557077133109359332126703815174227766413234006484252759940438860585254686872;
    uint256 constant IC7y = 13560898781651779643211041655721686598923189531520154711624774663015524153521;
    
    uint256 constant IC8x = 3123565560232866068587706839235589345426642238781277042351570570154927356927;
    uint256 constant IC8y = 8691260847491332486894645146062736704666960147764736616209279999375380768984;
    
    uint256 constant IC9x = 16187248154052025359178206310700368924323583161838299953212214405748797530821;
    uint256 constant IC9y = 6475542207900899163124185346868012145731081359122872402877987662599056463784;
    
    uint256 constant IC10x = 18952978721763041795344803285548239952153208671998445113479036469086361956796;
    uint256 constant IC10y = 300093174522350833272877853921360412387733573991725549216798719502086111272;
    
    uint256 constant IC11x = 11703748089162472796667873741521292148118000939416975521608212481085965111753;
    uint256 constant IC11y = 6074611848185206013881053393578003327992416734163056131274570567447818019571;
    
    uint256 constant IC12x = 14742126719237881550447546677373461280418103664001938344172070965689868433122;
    uint256 constant IC12y = 14201714585549402629724622953832040422746212789433150065671697854034904866002;
    
    uint256 constant IC13x = 18062262268019511125454853931840095001333713545541229706028373576837268073157;
    uint256 constant IC13y = 367934377808837228432711198553728644029952508661477589847448847268092733569;
    
    uint256 constant IC14x = 2566791321754547481057922189902442671521613704663462176087949591206860410371;
    uint256 constant IC14y = 2246135088982799135266600126783926797315042312494342024980815936660453649360;
    
    uint256 constant IC15x = 19622978976533729193853220513314211859892411612502725181932301707770984315827;
    uint256 constant IC15y = 1166761680320461479644917554174378128534332924292633237002435100154425148526;
    
    uint256 constant IC16x = 12683276992086617800365435263921979629604715035677622203573532945947765548054;
    uint256 constant IC16y = 10010316108860616993953945593077345995556465431788081793078511469932379715052;
    
    uint256 constant IC17x = 20422082751787542225713681602117945322123179477618344057305770394417478208902;
    uint256 constant IC17y = 1388984176786139938740907574982799353956847210622169452312304651736705090739;
    
    uint256 constant IC18x = 10045709456824802225971008929383431647289417702692123746437260843914731468337;
    uint256 constant IC18y = 809468354924853533655186039761271425689167532242803670772955986378774116314;
    
    uint256 constant IC19x = 20884420672089399275348860368030895584187141258540317188640962735801245615879;
    uint256 constant IC19y = 8767470364952818481078572165052391173193653426528194390791410774412657545949;
    
    uint256 constant IC20x = 13565332569143177814827372877257048433411361947038501418837478877672505134396;
    uint256 constant IC20y = 21296933503672306594093686706550932575618442986624194286226967117029206044695;
    
    uint256 constant IC21x = 17611502244304113632257338010519881364779499848666518292337072590097154018736;
    uint256 constant IC21y = 15719420189185152185916247266160415426163183961006927859703641936480237991969;
    
    uint256 constant IC22x = 4467739867993138662829419215311271714963387195665160101339226074426478014729;
    uint256 constant IC22y = 13553411558213551045953327679855636265479304764488706748553296351576362217464;
    
    uint256 constant IC23x = 3868947770343071260538433500649187178869332604406204637313164031525616107924;
    uint256 constant IC23y = 17169251552207857095432279386477927913852389078133648094106670524586218900018;
    
    uint256 constant IC24x = 17668791026541794826377414075283569364392588186048627949129338845141710818571;
    uint256 constant IC24y = 3719021198906594871687985151134588144724090780110952257213900214182062910845;
    
    uint256 constant IC25x = 5384918479088574165778749605025584546930481033437677550436154793824504213641;
    uint256 constant IC25y = 19293289623788121761911153355488160791081836790835249991524305952245178070537;
    
    uint256 constant IC26x = 14439569273059618606212489186770204880983563627009274042255349195762230688460;
    uint256 constant IC26y = 10308405764532006079271839402517711448373190896419277332061328401866592301271;
    
    uint256 constant IC27x = 17308875910232624329272226395063514264726538204569113464327486384446643289309;
    uint256 constant IC27y = 1493353514474785668033207993238321028753188355113109857709632312545110053266;
    
    uint256 constant IC28x = 18880506275764416677938137157393798797300868195445287603626674446203876861004;
    uint256 constant IC28y = 3799678885351214694919925421527947422915954479226586750560876539569496554575;
    
    uint256 constant IC29x = 12437461629456556533489500299609769800820300599201657433247127882863598797057;
    uint256 constant IC29y = 1609725211206838340281448365686940350184128469284204026740725976579806511275;
    
    uint256 constant IC30x = 11951785519719013083103861102264905206943278562489784557214874547509593802992;
    uint256 constant IC30y = 14849626765742047033931813195915758995966676858174041105667016827651687425782;
    
    uint256 constant IC31x = 12678035283442436576675198268818672689528848001401325545792722343276371377037;
    uint256 constant IC31y = 21597643126018987674473125476069635594248039935534934659696208429737549059720;
    
    uint256 constant IC32x = 8907419539260094336148119273779628935164725982903414317367928417616576748558;
    uint256 constant IC32y = 20412951182369155645458824230754424415463247981381654409139885145490631307312;
    
    uint256 constant IC33x = 14451395693752259542453362254891851520864917034260236184645182870018826345870;
    uint256 constant IC33y = 10376571817671060525822372518649372450263401691491728849107350374043475929260;
    
    uint256 constant IC34x = 20541256339899673004546885940936828408386872727246924891079603434911284397698;
    uint256 constant IC34y = 19040708819243476233335471091544871457944226948162682342879426152535279578963;
    
    uint256 constant IC35x = 9831695192826324558808813382315834506600921578748074753568968188041353577915;
    uint256 constant IC35y = 989385894777045354645583148625150495132851695142963686388344178320147951709;
    
    uint256 constant IC36x = 15421318013754433376792680686237046414381244661471474646945839797334037152690;
    uint256 constant IC36y = 1294736609894161490570997726438105481433191896323442111062957122761623929047;
    
    uint256 constant IC37x = 19141273481335365673241498035058550790527230778269221462628247719805152736022;
    uint256 constant IC37y = 5991843695254638631455622116347842101316210835871390239825644823712727418960;
    
    uint256 constant IC38x = 1628377579463438152150224809934059784856525077259721798180834155810680729795;
    uint256 constant IC38y = 8826756968348794270387079739633846708904361224820484151521610888301960464193;
    
    uint256 constant IC39x = 8217746974896788314309990848528157788210742997346065829698075084234044758754;
    uint256 constant IC39y = 20886067887604362408577995810896162463488560714433262705144650247506848306983;
    
    uint256 constant IC40x = 15910162727676189480210911689995015524387239733490490737198660605368056267141;
    uint256 constant IC40y = 21433457459038044226035591381064065605434113339046629862198856580640079266247;
    
    uint256 constant IC41x = 11078376122772426763162254116818803864060107131136119601517345784237434929261;
    uint256 constant IC41y = 7240195390257097139135804463514538945415912162410623177870527876647506936183;
    
    uint256 constant IC42x = 2621507153475856051383851049026962674118508028283239385316003814628011238407;
    uint256 constant IC42y = 16815580935523467509522405279543401929382979855385409959344297488007797242722;
    
    uint256 constant IC43x = 9085697157415938029632088062863385891167931636288608516691138304314135498447;
    uint256 constant IC43y = 7546985587052308035224837487854113350996958174447806363727157829527129476390;
    
    uint256 constant IC44x = 3045905121325462740577908981115973750908060900769153497973900657450961787290;
    uint256 constant IC44y = 3678651873551541048972577504708219249415516037548996163109769038625686243758;
    
    uint256 constant IC45x = 19458006316419096584913407497955103595653478860660362353007352377398380843225;
    uint256 constant IC45y = 16556953912054674045083653605648998054538437686764246777140077059818451078377;
    
    uint256 constant IC46x = 11158017862743875328246069022863643924574312755068338250976319182730908018354;
    uint256 constant IC46y = 565637565244112668330626171386290666613619746813870584227724589521711849499;
    
    uint256 constant IC47x = 10930476263311226528624205013455069956101274454079007682229758471812038872994;
    uint256 constant IC47y = 1765147793782698298425621886681571289967999267452108479136260465906974261071;
    
    uint256 constant IC48x = 897302025869823624148068711087860308661114872431946953493807374736658119375;
    uint256 constant IC48y = 10752680568023572471777954958193415162777115773151311955599423476797327389983;
    
    uint256 constant IC49x = 14027306148208702079232466970632247574029245917956739272402027942482860122554;
    uint256 constant IC49y = 5612855066452796470547719904057840392027185054721750326019815694917993444642;
    
    uint256 constant IC50x = 1945528103569549388276308139056480858382023585526072715636648227135031892910;
    uint256 constant IC50y = 5177815268182301401619151656153992713941606466042951020491919492885884806832;
    
    uint256 constant IC51x = 10070658109530050753146019193055211932206367254877204382655194462771837638170;
    uint256 constant IC51y = 18674848087040393311485963047517906663543631380166966307373018303760265309896;
    
    uint256 constant IC52x = 14774136544501631585023346853134550462051810487796324935138921277267680470153;
    uint256 constant IC52y = 18798629217525874673149321265346166673023573880436101709120893221366332231543;
    
 
    // Memory data
    uint16 constant pVk = 0;
    uint16 constant pPairing = 128;

    uint16 constant pLastMem = 896;

    function verifyProof(uint[2] calldata _pA, uint[2][2] calldata _pB, uint[2] calldata _pC, uint[52] calldata _pubSignals) public view returns (bool) {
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
            

            // Validate all evaluations
            let isValid := checkPairing(_pA, _pB, _pC, _pubSignals, pMem)

            mstore(0, isValid)
             return(0, 0x20)
         }
     }
 }
