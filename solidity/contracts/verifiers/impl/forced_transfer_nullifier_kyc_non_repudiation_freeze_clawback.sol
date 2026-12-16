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

contract Verifier_ForcedTransferNullifierKycNonRepudiationFreezeClawback {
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

    
    uint256 constant IC0x = 5338164741590049993440342965052428197911381890876147992702957956703496217027;
    uint256 constant IC0y = 1383632802740136570486775198106993394713855573140176378152123731717663822699;
    
    uint256 constant IC1x = 9592294786754599440109329776263245695189233015007019441804838522712013198966;
    uint256 constant IC1y = 315145565684563796860839097152631268031672086967752125122125664471123782205;
    
    uint256 constant IC2x = 21682242820641833911932902362865798887996099690477800612045542647012812831604;
    uint256 constant IC2y = 4383214836334809930420964538700610486447921449597282679019001553954000502215;
    
    uint256 constant IC3x = 6720014444341885148062775497911321043900732628456540092128679156622796678782;
    uint256 constant IC3y = 17024542552682429515272273545937854670248142815646873084357065253390900773907;
    
    uint256 constant IC4x = 3589449784890732717465006579485950341290120715892632099373858052500493377162;
    uint256 constant IC4y = 12508746687250530261972804180776498046230311914926617443655727080744848102630;
    
    uint256 constant IC5x = 20816897198340258669672941018398271313104562362110467178245133302088539976313;
    uint256 constant IC5y = 3281464854873025668395535565888266033965041492280180179632592633075384129998;
    
    uint256 constant IC6x = 12390367600296872509765498268595112554121265070205081424518518564875869946567;
    uint256 constant IC6y = 19295597200604420822923952876124573079089248870334694979627749881886468465972;
    
    uint256 constant IC7x = 6510770783626113980444219594260661026279583641081424263588943573002070544936;
    uint256 constant IC7y = 6239552884226597335549099664346262719739565041369373696080070428833759368227;
    
    uint256 constant IC8x = 6114527228614997587165363861792351529174724642182093886659623983535533390681;
    uint256 constant IC8y = 12332274189118159245950539675801238920531588730310590408323049784136714485606;
    
    uint256 constant IC9x = 20790641962245597488534372538399776290600725036157583228694933712926888491960;
    uint256 constant IC9y = 3734085256169873592647548348460380936785524633521203241496564825432457521032;
    
    uint256 constant IC10x = 11664082735948912439888315736823875666850545566642230131128204933303473678077;
    uint256 constant IC10y = 10028965395937206546209979039018251954524107412103759882497361946470842575628;
    
    uint256 constant IC11x = 6233740480492343032623304076360757688140136757903248637224835447355916155257;
    uint256 constant IC11y = 18264052781790206178508114674661892545726928441946050806746495349215349546736;
    
    uint256 constant IC12x = 2108788949869741864391704071570954551046311785094349099601747844082735414776;
    uint256 constant IC12y = 21057776560358061083810372844566431097893034903460417297037359405976380098587;
    
    uint256 constant IC13x = 4348197180026867157855179011998285868313187553390692778795352310870439034190;
    uint256 constant IC13y = 4269281926411523037365123933921804831452430531987855769774041067781882855975;
    
    uint256 constant IC14x = 2413029012211558943511731862440843278269849291556741281890763771665260836367;
    uint256 constant IC14y = 15190472439841993447278379429663268705813164871457989913646671412749555295881;
    
    uint256 constant IC15x = 7438297768849243153892450360066271355579972840051203688728297731634583990830;
    uint256 constant IC15y = 8716672618947432399086110562393482834303844294819003707056073655231896522813;
    
    uint256 constant IC16x = 15124815065243282819341364013975723949665824872613882651045434504879677670273;
    uint256 constant IC16y = 1983448981002262151623475359452985989767439105351365334713300151981669451289;
    
    uint256 constant IC17x = 3698509599456305381604599803960804075853733115399331936961486120063843307787;
    uint256 constant IC17y = 6471168352018225821289394120880787573248746321581589746516651509516248508845;
    
    uint256 constant IC18x = 18458433575334795194799078101877772254605456616386660351118462015066309353015;
    uint256 constant IC18y = 10285470323384032817869442104213277828777488935397449002005694347752074698591;
    
    uint256 constant IC19x = 9280113890624703675102402229621933613902392301236653261362047026243714564242;
    uint256 constant IC19y = 4795977690906572034226031299736506958233077630804929115467956710962782432364;
    
    uint256 constant IC20x = 15548017688147650131695513945812673461323942498637318190294108074079738513610;
    uint256 constant IC20y = 5533362948061064622139212195153203470758910559380531302005927563007737953366;
    
    uint256 constant IC21x = 1026425989168265558299025263656827431222901455269357524094098415614678779557;
    uint256 constant IC21y = 7320490659085550559574223757866711125819586173918358089122599556223129624189;
    
    uint256 constant IC22x = 1367313436489571624127054839428977734310467803118643967156098369062836592474;
    uint256 constant IC22y = 14651157105026311815498186835992252009371733846886257834595387702782656039531;
    
    uint256 constant IC23x = 7936478895106243521132594467900048142719198582121897214988759828212794420787;
    uint256 constant IC23y = 15284827833465670487736523922052506456586967923855978897786411070018894591715;
    
    uint256 constant IC24x = 10579244476546356272148582654540992069561675450138320405720319949445941631445;
    uint256 constant IC24y = 6119933696929240612410177655716999779069342887227963904867664199295540083201;
    
    uint256 constant IC25x = 20086321081129532970627499080259599439479981143510568570196638899026348827319;
    uint256 constant IC25y = 16323955721667861232914208006574938924543918750941545164127834711396445551126;
    
    uint256 constant IC26x = 15013870206974625765199157529263663460696843383093891882005281562669333298012;
    uint256 constant IC26y = 8284947617867864749134187932214808162297633917719873894141721618337350675273;
    
    uint256 constant IC27x = 11398463390947023334170061399842680496271006690563599485545884775369523012256;
    uint256 constant IC27y = 346299493588347489332813447966213781572128847487004309340855583381182460384;
    
    uint256 constant IC28x = 9637512348683031420851037034055372014866823972832450484138525021007777227045;
    uint256 constant IC28y = 8303292009620489399474867235750255017472381336275140884139422098379144285573;
    
    uint256 constant IC29x = 17969506455799628261181137200994247300749727415391214341124468279608475290610;
    uint256 constant IC29y = 18299205805754065881703838991336010099212337103273606683169918451622649048648;
    
    uint256 constant IC30x = 4426842686158040762057804868373168405416481137613286258928989926815725909571;
    uint256 constant IC30y = 10172802545207562666690850675944802050215495122395082832450402566290726522436;
    
    uint256 constant IC31x = 3665547226489379141934603525099514029203235140895148352994836744749345581658;
    uint256 constant IC31y = 1568072091029059209081470831180113654320759414604905528959105749236376854067;
    
    uint256 constant IC32x = 15541622317869033243349597446644505182196763362354108150727748063988174522703;
    uint256 constant IC32y = 16118402151403472946464962526230706851665229154381295643091175902004219282149;
    
    uint256 constant IC33x = 3706524627344985381571791359371137419598177692331853955862335915582167436241;
    uint256 constant IC33y = 5122846463178571892423161580671056922475978131621266379973111349837342220668;
    
    uint256 constant IC34x = 16781107747534504317604372622200725873573325526937089426140014690116851829029;
    uint256 constant IC34y = 4714577726401849509894494822622209252517936803215799063749694842717446901344;
    
    uint256 constant IC35x = 17424787079351862176564663702964654310772217625353525590096124123626723215403;
    uint256 constant IC35y = 5198546037960423570972213862659533261571745150049732125492870279511667665754;
    
    uint256 constant IC36x = 11385597609924297232845349956277539854158485996251250160021583151484532261631;
    uint256 constant IC36y = 19637970881021370549692357992692916276900838906404145701682253154443657966318;
    
    uint256 constant IC37x = 17638772027519010464412617326476589011231132565387296964366865624614040130371;
    uint256 constant IC37y = 13251510603829955575723797685976106965800466027534457784803506703796296308009;
    
    uint256 constant IC38x = 8532139237850815861170600627455179815246462212447769621906162831159764060382;
    uint256 constant IC38y = 5925116069524173984739414063723608705882325342122929609689090100269582360975;
    
    uint256 constant IC39x = 8945221377423790360996932632084202040235753195933241545773498388753242026111;
    uint256 constant IC39y = 3572172963055753143602600379040862310539139823800067763266819554321253122785;
    
    uint256 constant IC40x = 1012224230361338382723862805198715511952392011142869196747571675375575446783;
    uint256 constant IC40y = 18219518180861579813350790278192912823376361052043932343759652846140568839703;
    
    uint256 constant IC41x = 6795212011309121367451292327473822342996139856661197281895577984879297724263;
    uint256 constant IC41y = 6449697191560332675585651453887762122808632614825184407272795806547414932043;
    
    uint256 constant IC42x = 21639372543598193604905816700279284174304480400303827907351057806010795141648;
    uint256 constant IC42y = 1877135869990011401588394800694780246041376529841009902825766239402645498241;
    
    uint256 constant IC43x = 14866200070806435076733289185326332214183570996785325681792132151524715295207;
    uint256 constant IC43y = 13524022856921011012154070354757416523213290628969092881385436510825928495935;
    
    uint256 constant IC44x = 3265275654110955866304087023687827325110427449553802107988406777049166717614;
    uint256 constant IC44y = 6281660251889525623582690332184051022268429583062530315234648692008567074939;
    
    uint256 constant IC45x = 16458874879311953824895361312561591815176433858888137944165653502468161059934;
    uint256 constant IC45y = 1915076544512757572513134647214004146658847769419341716063345987849843953929;
    
    uint256 constant IC46x = 18214334195081066274027548826106305120262050782573200978852775259112802945963;
    uint256 constant IC46y = 7948002282509393374566304461238716595934761477647927745576323857655372464656;
    
    uint256 constant IC47x = 11540365407429439988317905765277623455660812965553782628372751425664085413630;
    uint256 constant IC47y = 21721259523577957870453375014917082897329533498303338310696988329584600694603;
    
    uint256 constant IC48x = 9437814730588881251886533541457950025811845673941384625304666822029093762234;
    uint256 constant IC48y = 9099619370011687407795109085347598146517326285053888020162534030946921254247;
    
    uint256 constant IC49x = 9418139813130028720530992980120972240444828331251389481361536958877320510343;
    uint256 constant IC49y = 9108933079641706975844916700077414145720988724325551957783623282127041751110;
    
    uint256 constant IC50x = 900122110210521851078724571201938735879441765600564441495772984969579606821;
    uint256 constant IC50y = 8963940030185970773998399103768849349606569560160661090875518411315916445551;
    
    uint256 constant IC51x = 357255995031694300428415237277051738729939032786201119827562953011921495467;
    uint256 constant IC51y = 1998094734575614520455660149336270032016675943283013381007840941521995329289;
    
    uint256 constant IC52x = 10783743954726261282889785012914091207645151325903689998958438421681201972736;
    uint256 constant IC52y = 6191251869325401686064762089498009629273854734132151843597386637401314848978;
    
    uint256 constant IC53x = 15174302868277305350469260516206163335663210053424933692506694350313296362309;
    uint256 constant IC53y = 17261976786116643183170972539069201313971640635713393445890831816492360566837;
    
    uint256 constant IC54x = 12256654585692092102765218856818173355984934484117442408868324792266036538003;
    uint256 constant IC54y = 15576999729495307074416820804961498631717653275134443707961071270463470149669;
    
    uint256 constant IC55x = 12739047780856187707152346377621614307862243631567805723287636537388362115162;
    uint256 constant IC55y = 214336273466132622082980912724347510833473916925448323389230846142586836036;
    
    uint256 constant IC56x = 11242528068703417846688328653784030942645242396741312863349746590370898389362;
    uint256 constant IC56y = 13373325171399876292356685070475101755960255369002531472408929460917595111225;
    
    uint256 constant IC57x = 210918481096063795734593652978970939934327332702700367556268424127324369847;
    uint256 constant IC57y = 12705826644361646993295630826785799961146946682039082966629562903089986777218;
    
    uint256 constant IC58x = 3857587477212014176251990445772672449808904611063723696728157113240667099057;
    uint256 constant IC58y = 12213216790389582577951205981623103827172237235804130304430096078903367552758;
    
 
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
