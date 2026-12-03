import sys,time,copy,unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"src"))
from proximus_sdk_solana.core import Action,Review,Client,ProximusError,require_executable
class ProtectionTests(unittest.TestCase):
 def test_binding_guards(self):
  action=Action("order","bank","card_payment","https://shop.example",{"amount_minor":"9007199254740993"},protection={"expected_environment":"production","max_age_seconds":120,"required_checks":["action_rules","decoded_effects"]})
  data={"ok":True,"request_id":"order","analysis_status":"completed","verdict":"allow","risk_score":0,"environment":"production","binding":{"version":"proximus-decision-v1","executable":True,"action":action.to_dict(),"environment":"production","action_digest":"a"*64,"missing_checks":[],"required_checks":action.protection["required_checks"],"expires_at_ms":int(time.time()*1000)+120000}}
  require_executable(action,Review.parse(data,"order"))
  for field,value in [("executable",False),("environment","sandbox"),("expires_at_ms",0),("missing_checks",["decoded_effects"]),("required_checks",["action_rules"]),("action",{})]:
   bad=copy.deepcopy(data);bad["binding"][field]=value
   with self.assertRaises(ProximusError):require_executable(action,Review.parse(bad,"order"))
 def test_guard_claim_roundtrip(self):
  class Stub(Client):
   claimed=False
   def request(self,path,**options):
    body=options.get("body",{})
    if path.endswith("/review/action"):
     self.expiry=int(time.time()*1000)+120000
     return {"ok":True,"request_id":body["request_id"],"analysis_status":"completed","verdict":"allow","risk_score":0,"environment":"production","binding":{"version":"proximus-decision-v1","action":body,"environment":"production","action_digest":"a"*64,"executable":True,"required_checks":body["protection"]["required_checks"],"missing_checks":[],"expires_at_ms":self.expiry}}
    replayed=self.claimed;self.claimed=True
    return {"ok":True,"execute":not replayed,"replayed":replayed,"execution_id":body["execution_id"],"request_id":body["action"]["request_id"],"environment":"production","action_digest":"a"*64,"expires_at_ms":self.expiry}
  client=Stub("prox_live_fixture");action=Action("order","bank","card_payment","https://shop.example",{"amount_minor":"1"})
  calls=[];client.protect_and_execute(action,lambda a,c,r:calls.append(c["execution_id"]))
  with self.assertRaises(ProximusError):client.protect_and_execute(action,lambda a,c,r:calls.append("duplicate"))
  self.assertEqual(calls,["order"])
