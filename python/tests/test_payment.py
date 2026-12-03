import copy,json,sys,time,threading,unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'src'))
from proximus_sdk_solana import PaymentFeeInput, PreparedPayment, estimate_payment_fees, payment_security_fee_fraction, reconcile_payment_gas, prepare_and_execute_payment
from proximus_sdk_solana.core import Action,Review,ProximusError

class PaymentTests(unittest.TestCase):
 def test_shared_contract(self):
  fixture=json.loads((Path(__file__).parent/'payment-fixtures.json').read_text())
  for item in fixture['fractions']:
   self.assertEqual(payment_security_fee_fraction(item['usd']),{k:item[k] for k in ('numerator','denominator')},item['usd'])
  for item in fixture['estimates']:
   i=item['input'];v=PaymentFeeInput(i['paymentAtomic'],i['paymentUsdMicros'],i['partnerFeeAtomic'],i['networkReserveAtomic'],i['mode'])
   self.assertEqual(estimate_payment_fees(v),item['expected'],i)
 def test_validation_and_reserve(self):
  args=['100000000','100000000','500000','200000','on_top']
  q=estimate_payment_fees(PaymentFeeInput(*args));self.assertEqual(q['maximum_total_atomic'],'101700000')
  self.assertEqual(reconcile_payment_gas(q,'120000'),{'network_cost_atomic':'120000','refund_atomic':'80000','actual_total_atomic':'101620000'})
  with self.assertRaises(ProximusError):reconcile_payment_gas(q,'200001')
  with self.assertRaises(ProximusError):reconcile_payment_gas({**q,'maximum_total_atomic':'1'},'0')
  for idx in range(4):
   for bad in ['-1','1.2','01',True,1.5,'1'+'0'*78]:
    a=args.copy();a[idx]=bad
    with self.assertRaises(ProximusError):estimate_payment_fees(PaymentFeeInput(*a))
 def test_execution(self):
  input=PaymentFeeInput('100000000','100000000','0','0','on_top');calls=[]
  action=Action('order','bank','card_payment','https://shop.example',{'amount_minor':'10100'})
  def prepare(fees):
   fees['maximum_total_atomic']='1' # Provider must not mutate the bound estimate.
   return PreparedPayment(action,int(time.time()*1000)+60000)
  def authorize(a):
   self.assertEqual(a.context['payment_fee_estimate']['maximum_total_atomic'],'101000000')
   bound=a.to_dict();bound['protection']={'expected_environment':'production','max_age_seconds':120,'required_checks':['action_rules','decoded_effects']}
   expiry=int(time.time()*1000)+120000
   return Review.parse({'ok':True,'request_id':a.request_id,'analysis_status':'completed','verdict':'allow','risk_score':0,'environment':'production','binding':{'version':'proximus-decision-v1','executable':True,'action':bound,'environment':'production','action_digest':'a'*64,'missing_checks':[],'required_checks':bound['protection']['required_checks'],'expires_at_ms':expiry},'execution_claim':{'ok':True,'execute':True,'replayed':False,'execution_id':a.request_id,'request_id':a.request_id,'environment':'production','action_digest':'a'*64,'expires_at_ms':expiry}},a.request_id)
  def execute(a,c,f):calls.append(c['execution_id']);return 'submitted'
  self.assertEqual(prepare_and_execute_payment(input,prepare,authorize,execute)['result'],'submitted')
  self.assertEqual(calls,['order']);calls.clear()
  for mutate in [lambda r:r.raw.update(verdict='block'),lambda r:r.raw['execution_claim'].update(replayed=True),lambda r:r.raw['binding']['action']['context']['payment_fee_estimate'].update(proximus_fee_atomic='0')]:
   def bad(a):
    r=authorize(a);mutate(r);return r
   with self.assertRaises(ProximusError):prepare_and_execute_payment(input,prepare,bad,execute)
  self.assertEqual(calls,[])
  with self.assertRaises(ProximusError):prepare_and_execute_payment(input,lambda f:PreparedPayment(action,0),authorize,execute)
  cancelled=threading.Event();cancelled.set()
  with self.assertRaises(ProximusError):prepare_and_execute_payment(input,prepare,authorize,execute,cancel=cancelled)
  def uncertain(a,c,f):calls.append('once');raise RuntimeError('provider disconnected')
  with self.assertRaises(RuntimeError):prepare_and_execute_payment(input,prepare,authorize,uncertain)
  self.assertEqual(calls,['once'])
