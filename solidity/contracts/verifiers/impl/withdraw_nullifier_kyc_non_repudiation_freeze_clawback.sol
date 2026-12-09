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

contract Verifier_WithdrawNullifierKycNonRepudiationFreezeClawback {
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

    
    uint256 constant IC0x = 19258971226740684732248722361826619170624207405296697178760186113657947120072;
    uint256 constant IC0y = 12297631291840943295225274847000795985593024236675690642150386483035797572963;
    
    uint256 constant IC1x = 3247658179000269503482256739808226581933176511169252893320085227064108746763;
    uint256 constant IC1y = 17496112782063281888256294270136813100050413041274983903901390528737511940041;
    
    uint256 constant IC2x = 4931951066901220937702170537126984104893236443925457752360564177847282749868;
    uint256 constant IC2y = 21393669355374004741884322605079557938511337700624081211547345245794122203398;
    
    uint256 constant IC3x = 12918529649718340254594539809174362240359427430189809721484795819024007884376;
    uint256 constant IC3y = 4879499007031710920933440562307505943438291315664652775471861808879819974849;
    
    uint256 constant IC4x = 6996036736434048926162390747373561272532003809484076822875910370351892061067;
    uint256 constant IC4y = 14935109041748042284288050838231698894561843796721966725529124619419725157823;
    
    uint256 constant IC5x = 1110597237587657851881229740774685055173737966408933346600709516474734334376;
    uint256 constant IC5y = 6092374745848591360432598734367573876196437332866820023858751894313428827356;
    
    uint256 constant IC6x = 18193404398177400142511419373881224988258463151192834495020941018793061757998;
    uint256 constant IC6y = 20865282226982181824349056574235641357907295547541686341470787377787822980633;
    
    uint256 constant IC7x = 20032700143297593464653757273949150551444645736857079808902142731261651533323;
    uint256 constant IC7y = 11299758170130809755162585558511374164085246251588271449745793803676326055566;
    
    uint256 constant IC8x = 3607900836170160003600864476104017467703657973031397321705201875497779233666;
    uint256 constant IC8y = 17674204726450397317519337684728644483784049701276092399740354560926776138106;
    
    uint256 constant IC9x = 21373154970109943323329388563923166925259149725391294288025910755369682997113;
    uint256 constant IC9y = 11952221788352851173644277420798355892513974148432034333304209169780455238342;
    
    uint256 constant IC10x = 11418237144078289354743998387317141778733767755220562115506426203052688529282;
    uint256 constant IC10y = 1914938082072430925124794213899942260193063853518488268977698034035763011174;
    
    uint256 constant IC11x = 16761332882074539808373233798162210504879825032483309277673705259492547060019;
    uint256 constant IC11y = 8771978938120399202246317411581626180174905196619558352919790776928140723697;
    
    uint256 constant IC12x = 10436717771775061063593513793427578546525159341555258406669652908788291414492;
    uint256 constant IC12y = 12495229656401894293884233703490961541746824662749536687355631539407593180953;
    
    uint256 constant IC13x = 4644202846192048554842294446349279802320871229049415314539847909245510376950;
    uint256 constant IC13y = 304007355925839922530208933343718373447431463058431992636854052144674733798;
    
    uint256 constant IC14x = 19983573255326462957946491626540802027889303301986723830906537034785674859752;
    uint256 constant IC14y = 10507543282184607845170752737037041622215426225396520391328712474641748145996;
    
    uint256 constant IC15x = 946180287942237993710965634315430182323994717955785147986361174161920213775;
    uint256 constant IC15y = 19182048247907717174322795474349991190033063769743534107901827445322563985184;
    
    uint256 constant IC16x = 20093310991757449509744128450433663623570563108451601189376502379615482839525;
    uint256 constant IC16y = 11462338426619406836860172047975140976038908462972987455378488685474066546964;
    
    uint256 constant IC17x = 12063466806129771045047962634469022545063876625607434763915295840563929529153;
    uint256 constant IC17y = 4643551157475365168888130088697335362770180706035407132018697044594459129684;
    
    uint256 constant IC18x = 9975316270305941996078072226454980929029119801125729593200840694695509706495;
    uint256 constant IC18y = 13283907663809670124119682709696229167624302928511923641239306313723747722038;
    
    uint256 constant IC19x = 12963293903752737046153137206000270178391496168033422156895062735334418525712;
    uint256 constant IC19y = 3667426093452901936359311761315079575355126323425562338130234299976404819011;
    
    uint256 constant IC20x = 19520426914200698015430108282895721736714079149961890351491028657490795093586;
    uint256 constant IC20y = 4507512651830119605448201507620168840779652817507158784142524498012172905826;
    
    uint256 constant IC21x = 19203115871459416663627375608190402096717481429417718009350503384261121151651;
    uint256 constant IC21y = 4109936907488873846032375052583208446160318660736139683398448278359653268269;
    
    uint256 constant IC22x = 9421430362508416593007763042361443907966815658692802760392422349789393784197;
    uint256 constant IC22y = 8970135050215840259634814840045535441225991273299512092385935835800505615728;
    
    uint256 constant IC23x = 11643577650365213113562467792851479751693949046819345536530304919044814736970;
    uint256 constant IC23y = 15762331350206322684289702297642380034241472005733152308772531673359391764354;
    
    uint256 constant IC24x = 9613579921847570233966752646317099865899688523797631654204817595303238777534;
    uint256 constant IC24y = 16551922755508789153136805219149179828605473672572224713592864848150933776535;
    
    uint256 constant IC25x = 7459562229782064224830222997570911287780701666613454516480575098175411337592;
    uint256 constant IC25y = 14381267425661400646391486726206288560705613981306876974789015717064522167850;
    
    uint256 constant IC26x = 9143822326814893716488416421672169730822654971013981832685653180370392362378;
    uint256 constant IC26y = 6008941462633671790613795885044184910754796664384033156808170492179357317571;
    
    uint256 constant IC27x = 10077796671409795313551199764998988393266929484057170924362891215319744206377;
    uint256 constant IC27y = 20251322906230161518616759334229068118859596546475361670798579190657980294434;
    
    uint256 constant IC28x = 11809434686177957444884899955350972686961636299462027994708013513035681977977;
    uint256 constant IC28y = 16642703066562890020198520789942201936253064454108478460502365706368475674966;
    
    uint256 constant IC29x = 1513815042725645685244653974464035390223553185631718843296138444057982826960;
    uint256 constant IC29y = 20023476571013309092722250391528391085276410874498736950901180478042460420899;
    
    uint256 constant IC30x = 16558799220846860782350563153490365418644458532103760346875455534420587434830;
    uint256 constant IC30y = 2931923831852756485083215652177744741808878211143411777047602515215767410179;
    
    uint256 constant IC31x = 13846849073695147337905876969514023057318220111542924398377606570026897338719;
    uint256 constant IC31y = 21517579351362418717227080000546045974886475072601230586825557218831612665639;
    
    uint256 constant IC32x = 513421707144741643076354358311431500438714508914520980880153891371533332673;
    uint256 constant IC32y = 2294156522015415373572099400760050329688762276761571381910877085920218421872;
    
    uint256 constant IC33x = 5644019863297997027160285130264925253776724895889746100910317882754147261415;
    uint256 constant IC33y = 21101299005282187138013630964228662096793529338209392708439083909644822216657;
    
    uint256 constant IC34x = 12238666149989021372061904658748740636347475061620130050010976566225333769660;
    uint256 constant IC34y = 12000460033512646367585854309817175392339377675208180171372441946367198377083;
    
    uint256 constant IC35x = 10631335645682717286354525027999964166050099787672768973776903845536018032524;
    uint256 constant IC35y = 19619811561816037872486383348073948773246084495958526047361000560237689005612;
    
    uint256 constant IC36x = 6069343440939480015752771925305010108555083893292097170841777798939564671748;
    uint256 constant IC36y = 16772703354826175992382902384441637905544931775851782920975626254239672590460;
    
    uint256 constant IC37x = 6085957314297926405788903165031388486682807663083117841814892016731144917513;
    uint256 constant IC37y = 8690730218790686300424619127013373548571048342782758511298122904994320072823;
    
    uint256 constant IC38x = 13675717326170160124115702230992969884059262010717444695072421174441026294638;
    uint256 constant IC38y = 13663484679865977524856519150001794511544190983086687235264067379095278737242;
    
    uint256 constant IC39x = 6092815511825278118021954499678685293419392036531705847140389625638364190329;
    uint256 constant IC39y = 13625470825134797338080307036009134541581972963378544061855030059065395298864;
    
    uint256 constant IC40x = 1338514403050086800061019944093320991280482444151177567903648370370328286695;
    uint256 constant IC40y = 3019620995249360654313265876250453847604176768653971850009726294676435159086;
    
    uint256 constant IC41x = 12089394013613963306611138787457244572265101652965718194006865480942250484697;
    uint256 constant IC41y = 10663137337979820211072304166225320679927276113221105291304595103433261007176;
    
    uint256 constant IC42x = 13128743815539804727810406055558574934656334292613155278539113790249581618318;
    uint256 constant IC42y = 4062270541224491692653161091871607381817287178693890106667058653051917812917;
    
    uint256 constant IC43x = 18021163631957299636734358317972230959194558048889781186637311736806841006886;
    uint256 constant IC43y = 21575375837852834647911141836911629110789970358825073034650715534133000366566;
    
    uint256 constant IC44x = 21457270249854779255413421269247301917870425680068520938982869343787524207423;
    uint256 constant IC44y = 5918958610775838170707823169304499631752315691410103509960467780666065704860;
    
    uint256 constant IC45x = 11801388542020542832465356470444781512279333767733616661659348756212854087826;
    uint256 constant IC45y = 2836721673210391194701229955708260924697539884565076753005775323628496346120;
    
    uint256 constant IC46x = 16972410042795013741733973094558180815851315254246016949382470198828773193434;
    uint256 constant IC46y = 15647484621870730942948828828454057372965846325346902175224087857181757615381;
    
    uint256 constant IC47x = 3330080071234083449305448381087684286555784022779152389044115849762211118786;
    uint256 constant IC47y = 7034033744204873778247521320179837468177765990723356413794545587741624457480;
    
    uint256 constant IC48x = 18952563794336005823406373940892556433050171099541786416429095345544667515145;
    uint256 constant IC48y = 3931912876490387291062129619943696144495337743326642636945999668837267951283;
    
    uint256 constant IC49x = 19218937679154452373123012909878997432381575454969359675969637078784226615267;
    uint256 constant IC49y = 5500545143312225248982052613299126794791356514216531602437748595776382535775;
    
    uint256 constant IC50x = 12331230031950065981689557541949680473201971233543257851278875304764877733768;
    uint256 constant IC50y = 428065827415281366243042907581794822639853095816394178312886964847387518626;
    
    uint256 constant IC51x = 5302484409708429999339706099607932274444617285808392846730922564703624710088;
    uint256 constant IC51y = 8654907091942837601745290630723258533927739003832022456825035561498652185691;
    
 
    // Memory data
    uint16 constant pVk = 0;
    uint16 constant pPairing = 128;

    uint16 constant pLastMem = 896;

    function verifyProof(uint[2] calldata _pA, uint[2][2] calldata _pB, uint[2] calldata _pC, uint[51] calldata _pubSignals) public view returns (bool) {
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
            

            // Validate all evaluations
            let isValid := checkPairing(_pA, _pB, _pC, _pubSignals, pMem)

            mstore(0, isValid)
             return(0, 0x20)
         }
     }
 }
