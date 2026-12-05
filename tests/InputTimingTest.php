<?php
require_once dirname(__DIR__) . '/includes/class-webdecoy-input-timing.php';
require_once dirname(__DIR__) . '/includes/class-webdecoy-browser-report.php';
TestRunner::test('input timing matches shared fixtures without changing forwarded score or flags', function () {
 $fixtures = json_decode(file_get_contents(__DIR__.'/fixtures/input-timing.json'),true);
 foreach ($fixtures['cases'] as $case) {
  $observation=WebDecoy_Input_Timing::observe($case['signals']);
  TestRunner::assertSame($case['status'],$observation['status'],$case['name']);
  TestRunner::assertSame('observe',$observation['mode']);
  $report=WebDecoy_Browser_Report::build(['s'=>12,'f'=>['webdriver'],'input_evidence'=>$case['signals']], '');
  TestRunner::assertSame(12,$report['s']); TestRunner::assertSame(['webdriver'],$report['f']);
  TestRunner::assertSame($case['status'],WebDecoy_Input_Timing::observe($report['input_evidence'])['status']);
 }
});
TestRunner::test('input evidence drops arbitrary text, verdicts and invalid numeric values',function(){
 $raw=['status'=>'detected','value'=>'PRIVATE','behavioral'=>['totalPoints'=>'PRIVATE','touchEvents'=>true]];
 $report=WebDecoy_Browser_Report::build(['input_evidence'=>$raw], '');
 TestRunner::assertSame(false,strpos(json_encode($report),'PRIVATE'));
 TestRunner::assertSame('unknown',WebDecoy_Input_Timing::observe($report['input_evidence'])['status']);
});
