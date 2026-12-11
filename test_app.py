import unittest, io, zipfile, base64
from unittest.mock import patch
import app

def archive(files):
    b=io.BytesIO()
    with zipfile.ZipFile(b,'w',zipfile.ZIP_DEFLATED) as z:
        for p,v in files.items(): z.writestr(p,v)
    return b.getvalue()

class TestApp(unittest.TestCase):
    def test_merge(self):
        old={'items':[{'id':1,'title':'Old','extra':True},{'id':2}]}
        new={'items':[{'id':1,'title':'New'},{'id':3}]}
        self.assertEqual(app.merge(old,new),{'items':[{'id':1,'title':'New','extra':True},{'id':2},{'id':3}]})
    def test_ambiguous(self):
        with self.assertRaises(ValueError): app.merge([{'x':1}],[{'x':2}])
    def test_duplicates(self):
        with self.assertRaises(ValueError): app.parse_json(b'{"x":1,"x":2}')
    def test_zip(self):
        files,skipped=app.extract(archive({'project/library.json':'{}','project/.env':'secret'}),True)
        self.assertEqual(files,{'library.json':b'{}'});self.assertEqual(skipped,['.env'])
    def test_traversal(self):
        with self.assertRaises(app.Problem): app.extract(archive({'../oops':'bad'}))
    def test_case(self):
        with self.assertRaises(app.Problem): app.extract(archive({'A.txt':'a','a.txt':'b'}))
    def test_preview_publish(self):
        old=b'{"items":[{"id":1,"title":"old"},{"id":2}]}'
        raw=archive({'library.json':'{"items":[{"id":1,"title":"new"},{"id":3}]}','extra.txt':'hello'})
        calls=[]
        def fake(t,p,method='GET',data=None):
            calls.append((p,method,data))
            if '/git/ref/heads/' in p:return {'object':{'sha':'head'}}
            if p.endswith('/git/commits/head'):return {'tree':{'sha':'tree'}}
            if p.endswith('/git/trees/tree?recursive=1'):return {'tree':[{'path':'library.json','type':'blob','mode':'100644','sha':app.gitsha(old),'size':len(old)}]}
            if '/git/blobs/' in p:return {'content':base64.b64encode(old).decode()}
            if p.endswith('/git/blobs'):return {'sha':'blob'}
            if p.endswith('/git/trees'):return {'sha':'newtree'}
            if p.endswith('/git/commits'):return {'sha':'newcommit'}
            if '/git/refs/heads/' in p:return {}
            raise AssertionError(p)
        with patch.object(app,'api',fake):
            p=app.preview({'token':'test','repo':'a/b','branch':'main','zip':base64.b64encode(raw).decode()})
            self.assertEqual([x['status'] for x in p['rows']],['new','mergeable'])
            result=app.apply({'token':'test','id':p['id'],'choices':{'library.json':'merge','extra.txt':'replace'},'message':'Update'})
            self.assertEqual(result['count'],2)
            self.assertEqual(calls[-1][2],{'sha':'newcommit','force':False})
            self.assertEqual(sum(x[0].endswith('/git/commits') for x in calls),1)
if __name__=='__main__':unittest.main()
